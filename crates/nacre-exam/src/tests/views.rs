//! Offline exam vectors. Post and panel hashes below were independently
//! computed with reference/py/nacre_ref/{catalog,transactions,exam}.py.

use nacre_codec::{Hash, HashContext, VarU64, h, hash_object};
use nacre_order::TrialHeights;

use super::*;

const Z: Hash = [0; 32];

fn trial(r: u64, h: u64) -> ExamTrial {
    let heights = TrialHeights::new(&OrderParameters::private_tiny(), r, h).unwrap();
    ExamTrial {
        anchor: [heights.a as u8; 32],
        start: heights.a,
        trial: heights.j,
        draw_height: heights.s,
    }
}

fn digest(hex: &str) -> Hash {
    parse_hash(hex).unwrap()
}

#[test]
fn committed_originals_bind_retired_families_and_joins() {
    let (base, mut store) = staged();
    let genesis = traces().genesis().unwrap();
    let mut history = ExamHistory::new(base);
    let pool: Pool = store.get(ObjectKind::Pool, genesis.pool);
    let shard: Shard = store.get(
        ObjectKind::Shard,
        pool.loss.as_slice()[0].shards.as_slice()[0],
    );
    let entries = shard.entries.into_inner();
    let [first, second, ..] = entries.as_slice() else {
        unreachable!()
    };

    fn with_bucket(
        store: &mut Store,
        genesis: &Genesis,
        pool: &Pool,
        entries: Vec<Entry>,
    ) -> Catalog<Fixture> {
        let count = entries.len() as u32;
        let shard = store.put(
            ObjectKind::Shard,
            &Shard {
                kind: 0,
                entries: list(entries),
            },
        );
        let mut pool = pool.clone();
        let mut losses = pool.loss.into_inner();
        losses[0].count = count;
        losses[0].shards = list(vec![shard]);
        pool.loss = list(losses);
        let mut genesis = genesis.clone();
        genesis.pool = store.put(ObjectKind::Pool, &pool);
        stage_fixture(&genesis, store).unwrap()
    }

    let reduced = with_bucket(&mut store, &genesis, &pool, entries[1..].to_vec());
    assert_eq!(reduced.bucket(0).unwrap().len(), 300);
    history.activate(10, reduced, &mut store).unwrap();
    let original = stage_fixture(&genesis, &mut store).unwrap();
    history.activate(20, original, &mut store).unwrap();
    let member = Member {
        kind: 0,
        problem: first.problem,
    };
    assert_eq!(
        history.catalog_difference(20).unwrap().collect::<Vec<_>>(),
        vec![(first.family, None, Some(member))]
    );

    let mut renamed: Problem = store.get(ObjectKind::Problem, first.problem);
    renamed.family = [255; 32];
    let pid = store.put(ObjectKind::Problem, &renamed);
    let mut changed = entries[1..].to_vec();
    changed.push(Entry {
        family: renamed.family,
        problem: pid,
    });
    let changed = with_bucket(&mut store, &genesis, &pool, changed);
    assert!(matches!(
        history.check_base(&changed, &mut store),
        Err(Error::Invalid("historical family label"))
    ));

    let mut joined: Problem = store.get(ObjectKind::Problem, first.problem);
    let sibling: Problem = store.get(ObjectKind::Problem, second.problem);
    let mut sources = joined.sources.into_inner();
    sources.extend_from_slice(sibling.sources.as_slice());
    sources.sort_unstable();
    joined.sources = SortedSet::new(sources).unwrap();
    let Body::Loss(document) = joined.body else {
        unreachable!()
    };
    let mut document: Document = store.get(ObjectKind::Document, document);
    document.sources = joined.sources.clone();
    joined.body = Body::Loss(store.put(ObjectKind::Document, &document));
    let pid = store.put(ObjectKind::Problem, &joined);
    let mut entries = entries;
    entries[0].problem = pid;
    entries.remove(1);
    let joined = with_bucket(&mut store, &genesis, &pool, entries);
    let mut branch = history.clone();
    branch.activate(30, joined, &mut store).unwrap();
    let original = stage_fixture(&genesis, &mut store).unwrap();
    assert!(matches!(
        branch.check_base(&original, &mut store),
        Err(Error::Invalid("historical family split"))
    ));
    history.check_base(&original, &mut store).unwrap();
}

fn blob(data: Vec<u8>) -> Blob {
    Blob {
        data: BoundedBytes::new(data).unwrap(),
    }
}

struct Tx {
    bytes: Vec<u8>,
    action: std::ops::Range<usize>,
    /// The Tx version of the rules that included the opening.
    version: u16,
}

impl Tx {
    // The single-byte synthetic alphabet is confined to this test module.
    fn open(pool: Hash, nonce: u64, symbol: u8, kind: u8, len: usize) -> Self {
        let original = blob(vec![symbol; len]);
        let notices = blob(b"private test only".to_vec());
        let provenance = blob(
            [
                vec![1, 0, 0],
                string::<4091>("offline synthetic").encode_to_vec(),
            ]
            .concat(),
        );
        let source = Source {
            corpus: string("synthetic"),
            uri: string("urn:fixture"),
            revision: string("1"),
            license: string("CC0-1.0"),
            license_uri: string("urn:fixture"),
            notices: hash_object(HashContext::ExamBlob, &notices),
            provenance: hash_object(HashContext::ExamBlob, &provenance),
            original: hash_object(HashContext::ExamBlob, &original),
            transform: string("verbatim"),
        };
        let mut bytes = vec![1, 0];
        bytes.extend_from_slice(b"NT1\0\0\0\0\0");
        [3u8; 32].encode(&mut bytes);
        0u16.encode(&mut bytes);
        nonce.encode(&mut bytes);
        bytes.extend_from_slice(&[0, 0]); // Master, no initial rule
        1u128.encode(&mut bytes);
        0u128.encode(&mut bytes);
        500000u64.encode(&mut bytes);
        504u64.encode(&mut bytes);
        bytes.extend_from_slice(&[0, 1]); // no sponsor, one action
        let start = bytes.len();
        bytes.push(57);
        [symbol; 32].encode(&mut bytes); // seal, distinct from opening Tx ID
        Z.encode(&mut bytes);
        pool.encode(&mut bytes);
        bytes.push(kind);
        source.encode(&mut bytes);
        original.encode(&mut bytes);
        notices.encode(&mut bytes);
        provenance.encode(&mut bytes);
        VarU64(len as u64).encode(&mut bytes);
        for _ in 0..len {
            u32::from(symbol - 33).encode(&mut bytes);
        }
        let deposit = 1_000_000 + 1000 * (bytes.len() - start + 16) as u128;
        deposit.encode(&mut bytes);
        let action = start..bytes.len();
        bytes.push(0); // empty memo
        Self {
            bytes,
            action,
            version: 1,
        }
    }

    /// The same opening inside a Tx of another version, with its own ID.
    fn with_version(mut self, version: u16) -> Self {
        self.bytes[..2].copy_from_slice(&version.to_le_bytes());
        self.version = version;
        self
    }

    fn id(&self) -> Hash {
        h(HashContext::Tx, &self.bytes)
    }

    fn at(&self, height: u64, index: u32) -> Opening<'_> {
        Opening {
            height,
            index,
            tx: &self.bytes,
            tx_version: self.version,
        }
    }
}

#[test]
fn view_encoding_is_bounded_and_preserves_execution_order() {
    let empty = View::new(Z, &[]).unwrap();
    let mut raw = vec![0; 35];
    raw[0] = 1;
    assert_eq!(empty.encode_to_vec(), raw);
    assert_eq!(View::decode_exact(&raw).unwrap(), empty);
    assert_eq!(
        empty.hash(),
        digest("93ecf2f1e74941889cf47e28b38bd1b12388948b085eb3ba38a5791c812c3e0b")
    );
    let ids: Vec<_> = (0..9).rev().map(|n| [n; 32]).collect();
    let full = View::new(Z, &ids[..8]).unwrap();
    assert_eq!(full.posts(), &ids[..8]);
    let bytes = full.encode_to_vec();
    assert_eq!(bytes.len(), 291);
    assert_eq!(View::decode_exact(&bytes).unwrap(), full);
    assert!(View::new(Z, &ids).is_err());
    assert!(View::new(Z, &[Z, Z]).is_err());
    let mut repeated = bytes.clone();
    repeated.copy_within(35..67, 67);
    assert!(View::decode_exact(&repeated).is_err());
    raw[34] = 9;
    assert!(View::decode_exact(&raw).is_err());
    raw[34] = 0x80;
    raw.push(0);
    assert!(View::decode_exact(&raw).is_err());
    raw.truncate(35);
    raw[34] = 0;
    raw[0] = 2;
    assert!(View::decode_exact(&raw).is_err());
}

#[test]
fn even_an_empty_regular_view_differs_from_a_migration_base_draw() {
    let (catalog, _) = staged();
    let mut history = ExamHistory::new(catalog);
    let pool = history.active().pins().pool;
    let migration = history.active().migration_draw(Z).unwrap();
    let regular = history.active().draw(Z).unwrap();
    let resolved = history
        .record_view(trial(500, 501), &[], |_| unreachable!())
        .unwrap();
    assert_eq!(resolved.draw(Z).unwrap(), regular);
    assert_eq!(
        regular.pool(),
        digest("f9ff9c3b4939927e16a199d6338bfef6454e6a5b40336e12ffee8bc01fbd9c08")
    );
    assert_eq!(
        regular.hash(),
        digest("beca38fd644416799e3c4e84864fabe51cf8ff23df65f40300d7205e5ac23c8d")
    );
    assert_eq!(migration.pool(), pool);
    assert_eq!(
        migration.hash(),
        digest("a301aee90e8ded982f47de188b50469499b9abd1210b13b2762c6274365fb0dc")
    );
    assert_ne!(
        regular.guard_seed(1513, 0).unwrap(),
        migration.guard_seed(1513, 0).unwrap()
    );
    assert!(regular.verify_receipt(&migration.encode_to_vec()).is_err());
}

#[test]
fn eight_posts_merge_into_one_bucket_without_reordering_the_view() {
    let (catalog, mut store) = staged();
    let pins = catalog.pins();
    let base = catalog.bucket(0).unwrap().to_vec();
    let suite = catalog.bucket(17).unwrap().to_vec();
    let mut history = ExamHistory::new(catalog);
    let txs: Vec<_> = b"QWSXTLMZ"
        .iter()
        .enumerate()
        .map(|(i, &symbol)| Tx::open(pins.pool, i as u64, symbol, 0, 167))
        .collect();
    let ids: Vec<_> = txs.iter().map(Tx::id).collect();
    let t = trial(500, 501);
    let view = history
        .record_view(t, &ids, |id| {
            let i = ids.iter().position(|&x| x == id).unwrap();
            Ok(Some(txs[i].at(503 + (i / 4) as u64, (i % 4) as u32)))
        })
        .unwrap();
    assert_eq!(view.view().posts(), ids);
    assert_eq!(
        view.view().hash(),
        digest("1e000ac51ad25614b8075fe315ba7785dd8d675f15f2afef43437d55b56799cf")
    );
    let first = &view.openings()[0];
    assert_eq!(
        first.tx_id,
        digest("511139eb39f80d5ad4a586404fa6bed050fb1094a5ccfc3c47b97dd39f533fc4")
    );
    assert_eq!(
        first.indexed.entry.family,
        digest("3b2b7e8a874d17066118df27dad0e21d9bb8106f34d93236ed445f83a2da27f8")
    );
    assert_eq!(first.document.rendered, first.indexed.entry.family);
    assert_eq!(
        first.document.sources.as_slice(),
        &[digest(
            "f3c419abe555142136a72e644cfdef251b27ae88be77b379fe7b15c65324795c"
        )]
    );
    assert_eq!(first.problem.sources, first.document.sources);
    assert_eq!(
        first.problem.body,
        Body::Loss(digest(
            "5321f26ad1201031518076025330551a96bdb13edb50c304cdfbd6c692555953"
        ))
    );
    assert_eq!(
        first.indexed.entry.problem,
        digest("2d0c93769dc7d698c3fe223dac9ce56b09923ce723e6505f5469e6d1797fcf7c")
    );
    let mut dense = base.clone();
    dense.extend(view.openings().iter().map(|post| post.indexed));
    dense.sort_by_key(|e| e.entry.family);
    assert_eq!(view.count(0), Some(309));
    for (i, entry) in dense.iter().enumerate() {
        assert_eq!(view.entry(0, i as u32), Some(entry));
        let problem = view.load_problem(0, i as u32, &mut store).unwrap();
        assert_eq!(
            hash_object(HashContext::ExamProblem, &problem),
            entry.entry.problem
        );
    }
    assert_eq!(view.entry(0, 309), None);
    assert_eq!(view.entry(0, u32::MAX), None);
    assert_eq!(view.count(25), None);
    assert_eq!(view.entry(25, 0), None);
    for (i, entry) in suite.iter().enumerate() {
        assert_eq!(view.entry(17, i as u32), Some(entry));
    }

    let draw = view.draw(Z).unwrap();
    assert_eq!(
        draw.hash(),
        digest("29ebd2d4a07a568eb04dd0e095d03caa79c8328a079577f9be5993a6a60a9641")
    );
    assert_eq!(
        draw.guard_turn(1513, 0).unwrap().base,
        digest("5dac5358c8d525a092c45bfcba2703b094296bf971afc5faa1464e567937234a")
    );
    assert_eq!(draw.receipt().pool, view.view().hash());
    assert_eq!(draw.loss_targets(), LOSS_TARGETS);
    draw.verify_receipt(&draw.encode_to_vec()).unwrap();
    let mut hits = 0;
    for (i, item) in draw.items().iter().take(300).enumerate() {
        assert_eq!(item.row.family, dense[item.ordinal as usize].entry.family);
        if let Some(post) = view
            .openings()
            .iter()
            .find(|p| p.problem.family == item.row.family)
        {
            hits += 1;
            let ids = draw
                .load_loss_window(i, &mut |_, _| unreachable!())
                .unwrap();
            let start = item.row.start as usize;
            assert_eq!(ids, post.document.tokens.as_slice()[start..start + 160]);
        }
    }
    assert_eq!(hits, 8);
    assert_eq!(history.active().bucket(0).unwrap(), base);
    assert_eq!(history.active().pins(), pins);
}

#[test]
fn retry_and_reorg_restore_the_selected_view_and_retire_posts() {
    let (catalog, mut store) = staged();
    let pool = catalog.pins().pool;
    let before = ExamHistory::new(catalog);
    let mut opened = before.clone();
    let mut alternative = before.clone();
    let t = trial(500, 501);
    let retry = trial(500, 519);
    let tx = Tx::open(pool, 0, b'Q', 0, 167);
    let view = opened
        .record_view(t, &[tx.id()], |_| Ok(Some(tx.at(503, 2))))
        .unwrap();
    let draw = view.draw(Z).unwrap();
    assert_eq!(
        view.view().hash(),
        digest("8a4cb8224e24660d339ede92daf56443b03b885f8fe699822a95dcf7b2ae3db1")
    );
    assert_eq!(
        draw.hash(),
        digest("d5111f444e516ad0e66b82c55cfc849b489b01df143ba06356401058e564ef5c")
    );
    assert_eq!(draw.items()[40].ordinal, 67);
    assert_eq!(
        draw.items()[40].row.problem,
        view.openings()[0].indexed.entry.problem
    );
    assert!(opened.view(ExamTrial { anchor: Z, ..t }).is_none());
    assert!(opened.view(ExamTrial { trial: 1, ..t }).is_none());
    assert!(opened.record_view(t, &[], |_| unreachable!()).is_err());
    // On the competing branch the only opening had outcome 1. Its receipt
    // also has status 0, but the ledger's agreement list is empty.
    let other = alternative
        .record_view(t, &[], |_| unreachable!())
        .unwrap()
        .draw(Z)
        .unwrap();
    assert_ne!(other.pool(), draw.pool());
    assert!(other.verify_receipt(&draw.encode_to_vec()).is_err());
    let tokens = vec![u32::from(b'Q' - 33); 167];
    assert!(opened.duplicate(Z, Z, &tokens, &mut store).unwrap());
    assert!(!alternative.duplicate(Z, Z, &tokens, &mut store).unwrap());
    assert!(before.view(t).is_none());
    assert!(
        opened
            .record_view(retry, &[tx.id()], |_| Ok(Some(tx.at(521, 0))))
            .is_err()
    );
    let fresh = opened.record_view(retry, &[], |_| unreachable!()).unwrap();
    assert_eq!(fresh.count(0), Some(301));
    assert_eq!(fresh.draw(Z).unwrap(), other);
    // The historical view is still usable for disputes after retirement.
    assert_eq!(opened.view(t).unwrap().draw(Z).unwrap(), draw);
    // A competing draw with the same A, a and j has its own post history.
    let mut replayed = before;
    replayed
        .record_view(t, &[tx.id()], |_| Ok(Some(tx.at(503, 2))))
        .unwrap();
    assert_eq!(replayed.view(t).unwrap().draw(Z).unwrap(), draw);
    assert_eq!(alternative.view(t).unwrap().draw(Z).unwrap(), other);
}

#[test]
fn activation_pins_old_views_and_retains_all_base_novelty() {
    let (base, mut store) = staged();
    let mut genesis = traces().genesis().unwrap();
    let pool = base.pins().pool;
    let tx = Tx::open(pool, 0, b'Q', 0, 167);
    let t = trial(500, 501);
    let mut history = ExamHistory::new(base);
    let old = history
        .record_view(t, &[tx.id()], |_| Ok(Some(tx.at(503, 0))))
        .unwrap()
        .draw(Z)
        .unwrap();
    let mut preimage = 1u16.encode_to_vec();
    preimage.extend_from_slice(b"NT1\0\0\0\0\0");
    [1u8; 32].encode(&mut preimage); // proposal
    [2u8; 32].encode(&mut preimage); // actual P.id at 505
    let seed = h(HashContext::MigrationDraw, &preimage);
    let migration = history.active().migration_draw(seed).unwrap();
    assert_eq!(
        migration.hash(),
        digest("1efc0859c35fea1ee88ae6db690b2cf28b784e77d4568820f0e0347764c456aa")
    );
    assert_eq!(migration.pool(), pool);
    let previous = history.clone();
    // Recommit a replacement rendering and token sequence to change the Pool.
    let mut problem = store.loss_problem(&genesis, 0);
    let Body::Loss(old_doc) = problem.body else {
        unreachable!()
    };
    let mut doc: Document = store.get(ObjectKind::Document, old_doc);
    let old_tokens = doc.tokens.into_inner();
    let tokens = vec![93; 160];
    doc.tokens = list(tokens.clone());
    doc.rendered = store.put(ObjectKind::Blob, &blob(b"  A\r\n B\t C\x0b".to_vec()));
    let normalized = hash_object(HashContext::ExamBlob, &blob(b"A B C".to_vec()));
    let new_doc = store.put(ObjectKind::Document, &doc);
    problem.body = Body::Loss(new_doc);
    store.replace_loss_problem(&mut genesis, 0, problem);
    let next = stage_fixture(&genesis, &mut store).unwrap();
    assert_ne!(pool, next.pins().pool);
    assert!(
        !history
            .duplicate(doc.rendered, normalized, &tokens, &mut store)
            .unwrap()
    );
    history.activate(506, next, &mut store).unwrap();
    assert_eq!(history.active().pins().pool, genesis.pool);
    assert_eq!(
        history.catalog_at(505).migration_draw(seed).unwrap(),
        migration
    );
    assert_eq!(history.catalog_at(506).pins().pool, genesis.pool);
    assert!(history.duplicate(doc.rendered, Z, &[], &mut store).unwrap());
    assert!(history.duplicate(Z, normalized, &[], &mut store).unwrap());
    assert!(history.duplicate(Z, Z, &tokens, &mut store).unwrap());
    assert!(history.duplicate(Z, Z, &old_tokens, &mut store).unwrap());
    assert!(
        !history
            .duplicate(Z, Z, &old_tokens[..160], &mut store)
            .unwrap()
    );
    let key = ObjectKey::new(ObjectKind::Document, old_doc);
    let raw = store.records.remove(&key).unwrap();
    assert!(
        matches!(history.duplicate(Z, Z, &old_tokens, &mut store), Err(Error::Missing(k)) if k == key)
    );
    store.records.insert(key, raw);
    // A transition aborts the old attempt. The child starts a new trial.
    let next_trial = trial(506, 507);
    let stale = Tx::open(pool, 1, b'W', 1, 160);
    assert!(matches!(
        history.record_view(next_trial, &[stale.id()], |_| Ok(Some(stale.at(509, 0)))),
        Err(Error::Invalid("opening base"))
    ));
    let current = history
        .record_view(next_trial, &[], |_| unreachable!())
        .unwrap();
    assert_eq!(current.view().base(), genesis.pool);
    assert_eq!(current.entry(0, 0).unwrap().loss.unwrap().document, new_doc);
    assert_ne!(current.draw(Z).unwrap().pool(), old.pool());
    assert_eq!(history.view(t).unwrap().draw(Z).unwrap(), old);
    assert_ne!(
        history.active().migration_draw(seed).unwrap().hash(),
        migration.hash()
    );

    // Switching back to a prior base never brings a retired post back.
    history
        .activate(
            512,
            stage_fixture(&traces().genesis().unwrap(), &mut store).unwrap(),
            &mut store,
        )
        .unwrap();
    let returned = history
        .record_view(trial(512, 513), &[], |_| unreachable!())
        .unwrap();
    assert_eq!(returned.view().base(), pool);
    assert_eq!(returned.count(0), Some(301));
    assert!(
        history
            .duplicate(Z, normalized, &tokens, &mut store)
            .unwrap()
    );
    // A reorg before activation restores the earlier index, including its
    // original migration panel and excluding the orphan's novelty records.
    assert_eq!(previous.active().migration_draw(seed).unwrap(), migration);
    assert!(
        !previous
            .duplicate(doc.rendered, normalized, &tokens, &mut store)
            .unwrap()
    );
    assert!(previous.view(next_trial).is_none());
}

#[test]
fn activation_rechecks_retired_originals_copies_and_exact_tokens_against_parent() {
    let (base, mut store) = staged();
    let pool = base.pins().pool;
    let before = ExamHistory::new(base);
    let mut branch = before.clone();
    let t = trial(500, 501);
    let tx = Tx::open(pool, 0, b'Q', 0, 167);
    let panel = branch
        .record_view(t, &[tx.id()], |_| Ok(Some(tx.at(503, 0))))
        .unwrap()
        .view()
        .hash();
    let text = vec![b'Q'; 167];
    let mut padded = text.clone();
    padded.extend(b"\r\n\t");
    for (rendered, same_tokens) in [
        (text, false),
        (padded, false),
        (b"other rendering".to_vec(), true),
    ] {
        let mut genesis = traces().genesis().unwrap();
        let mut problem = store.loss_problem(&genesis, 0);
        let Body::Loss(old_doc) = problem.body else {
            unreachable!()
        };
        let mut doc: Document = store.get(ObjectKind::Document, old_doc);
        doc.rendered = store.put(ObjectKind::Blob, &blob(rendered));
        if same_tokens {
            doc.tokens = list(vec![u32::from(b'Q' - 33); 167]);
        }
        let id = store.put(ObjectKind::Document, &doc);
        problem.body = Body::Loss(id);
        store.replace_loss_problem(&mut genesis, 0, problem);
        let next = stage_fixture(&genesis, &mut store).unwrap();
        // The proposal passed before this trial opened. Recheck using the
        // actual branch, including data availability on token index hits.
        before.check_base(&next, &mut store).unwrap();
        if same_tokens {
            let key = ObjectKey::new(ObjectKind::Document, id);
            let raw = store.records.remove(&key).unwrap();
            assert!(matches!(
                branch.check_base(&next, &mut store),
                Err(Error::Missing(k)) if k == key
            ));
            store.records.insert(key, raw);
        }
        assert!(matches!(
            branch.activate(506, next, &mut store),
            Err(Error::Invalid("retired post in base"))
        ));
        assert_eq!(branch.active().pins().pool, pool);
        assert_eq!(branch.view(t).unwrap().view().hash(), panel);
    }
}

#[test]
fn bad_or_incomplete_histories_never_install_a_partial_view() {
    let (base, _) = staged();
    let pool = base.pins().pool;
    let mut history = ExamHistory::new(base);
    let t = trial(500, 501);
    let first = Tx::open(pool, 0, b'Q', 0, 160);
    let second = Tx::open(pool, 1, b'W', 6, 2048);
    let ids = [first.id(), second.id()];
    let mut record = |other: Option<Opening<'_>>| {
        history
            .record_view(t, &ids, |id| {
                if id == ids[0] {
                    Ok(Some(first.at(503, 2)))
                } else {
                    Ok(other.clone())
                }
            })
            .map(|_| ())
    };
    assert!(matches!(record(None), Err(Error::MissingOpening(id)) if id == ids[1]));
    assert!(matches!(record(Some(first.at(504, 1))), Err(Error::WrongOpening(id)) if id == ids[1]));
    for (height, index) in [(502, 5), (505, 7), (503, 2), (503, 1)] {
        assert!(record(Some(second.at(height, index))).is_err());
    }
    let mut truncated = second.at(504, 0);
    truncated.tx = &truncated.tx[..second.action.end];
    assert!(record(Some(truncated)).is_err());
    assert!(history.view(t).is_none());
    for (kind, len) in [(0, 159), (6, 2047), (6, 4097), (7, 160)] {
        let tx = Tx::open(pool, 0, b'Q', kind, len);
        assert!(
            history
                .record_view(t, &[tx.id()], |_| Ok(Some(tx.at(503, 0))))
                .is_err()
        );
    }
    let same_family = Tx::open(pool, 1, b'Q', 1, 160);
    assert!(
        history
            .record_view(t, &[ids[0], same_family.id()], |id| {
                Ok(Some(if id == ids[0] {
                    first.at(503, 0)
                } else {
                    same_family.at(504, 0)
                }))
            })
            .is_err()
    );
    let txs: Vec<_> = (0..5)
        .map(|i| Tx::open(pool, i, 65 + i as u8, 0, 160))
        .collect();
    let crowded: Vec<_> = txs.iter().map(Tx::id).collect();
    assert!(matches!(
        history.record_view(t, &crowded, |id| {
            let i = crowded.iter().position(|&x| x == id).unwrap();
            Ok(Some(txs[i].at(503, i as u32)))
        }),
        Err(Error::Invalid("openings per block"))
    ));
    assert!(history.view(t).is_none());
    let view = history
        .record_view(t, &ids, |id| {
            Ok(Some(if id == ids[0] {
                first.at(503, 2)
            } else {
                second.at(504, 0)
            }))
        })
        .unwrap();
    assert_eq!(view.count(0), Some(302));
    assert_eq!(view.count(6), Some(62));
    assert_eq!(view.openings()[1].indexed.loss.unwrap().ids, 2048);
}

#[test]
fn transition_before_draw_retires_confirmed_openings_without_a_view() {
    let (base, mut store) = staged();
    let pool = base.pins().pool;
    let mut branch = ExamHistory::new(base);
    let mut uninterrupted = branch.clone();
    let tx = Tx::open(pool, 0, b'Q', 0, 167);
    let t = trial(500, 501);
    let ids = [tx.id()];
    assert!(
        branch
            .retire_interrupted(t, 504, &ids, |_| Ok(Some(tx.at(504, 0))))
            .is_err()
    );
    branch
        .retire_interrupted(t, 504, &ids, |_| Ok(Some(tx.at(503, 0))))
        .unwrap();
    // Even a scheduled transition leaving the original rules in force
    // interrupts the opening window and invalidates the old attempt.
    branch
        .activate(
            504,
            stage_fixture(&traces().genesis().unwrap(), &mut store).unwrap(),
            &mut store,
        )
        .unwrap();
    assert!(branch.view(t).is_none());
    assert!(
        branch
            .record_view(t, &ids, |_| Ok(Some(tx.at(503, 0))))
            .is_err()
    );
    let after = trial(504, 505);
    let again = Tx::open(pool, 1, b'Q', 1, 167);
    assert!(matches!(
        branch.record_view(after, &[again.id()], |_| Ok(Some(again.at(507, 0)))),
        Err(Error::Invalid("duplicate opening"))
    ));
    branch.record_view(after, &[], |_| unreachable!()).unwrap();
    assert!(branch.view(after).unwrap().openings().is_empty());
    assert!(
        uninterrupted
            .record_view(t, &ids, |_| Ok(Some(tx.at(503, 0))))
            .is_ok()
    );
}

#[test]
fn opening_framing_follows_variable_authorities_and_rejects_bad_copies() {
    let tx = Tx::open(Z, 0, b'Q', 0, 4096);
    let expected = tx.at(503, 0).derive(tx.id(), Z).unwrap();
    let start = tx.action.start;
    // A first-use sender with a Recovery wrapper, a Threshold child, and
    // a first-use sponsor. Only framing is exercised here.
    let mut raw = tx.bytes[..53].to_vec();
    raw.extend([1, 2, 0, 1]); // Some Recovery, primary Single HybridSlh
    raw.extend([0; 64]);
    raw.extend([1, 1, 0, 1, 0]); // Threshold, one Hybrid
    raw.extend([0; 1984]);
    raw.extend([1, 0, 1, 0, 0, 0]); // weight and recovery delay
    raw.extend(&tx.bytes[54..start - 2]);
    raw.push(1);
    raw.extend([4; 32]);
    raw.extend([0; 10]);
    raw.extend([1, 0, 1]); // Some Single HybridSlh
    raw.extend([0; 64]);
    raw.extend(&tx.bytes[start - 1..tx.action.end]);
    BoundedBytes::<256>::new(vec![57; 256])
        .unwrap()
        .encode(&mut raw);
    let opening = Opening {
        height: 503,
        index: 0,
        tx: &raw,
        tx_version: 1,
    };
    let derived = opening.derive(h(HashContext::Tx, &raw), Z).unwrap();
    assert_eq!(expected.indexed, derived.indexed);
    assert_ne!(expected.tx_id, derived.tx_id);

    // Rehash malformed Tx bodies so each reaches the inner checks.
    let reject = |raw: &[u8]| {
        let open = Opening {
            height: 503,
            index: 0,
            tx: raw,
            tx_version: 1,
        };
        assert!(open.derive(h(HashContext::Tx, raw), Z).is_err());
    };
    for (offset, value) in [
        (0, 2),                    // Tx version
        (52, 1),                   // session signer
        (start - 1, 2),            // two actions
        (start, 56),               // seal instead of opening
        (start + 98, 2),           // Source version
        (tx.action.end - 17, 255), // last token >= V
    ] {
        let mut bad = tx.bytes.clone();
        bad[offset] = value;
        reject(&bad);
    }
    let mut bad = tx.bytes.clone();
    let text = bad.windows(128).position(|w| w == [b'Q'; 128]).unwrap();
    bad[text] ^= 1;
    reject(&bad);
    reject(&tx.bytes[..tx.action.end]);
    reject(&[tx.bytes, vec![0]].concat());
}

#[test]
fn contributor_documents_follow_the_posting_transaction_version() {
    let tx = Tx::open(Z, 0, b'Q', 0, 4096);
    let expected = tx.at(503, 0).derive(tx.id(), Z).unwrap().document;
    // The same agreed 57 inside a version 3 Tx of the founding profile.
    let mut raw = tx.bytes.clone();
    raw[..2].copy_from_slice(&3u16.to_le_bytes());
    let id = h(HashContext::Tx, &raw);
    let opening = Opening {
        height: 503,
        index: 0,
        tx: &raw,
        tx_version: 3,
    };
    let (document_id, document) = opening.contributor_document(id, Z, 3).unwrap();
    assert_eq!(document, expected);
    assert_eq!(
        document_id,
        hash_object(HashContext::ExamDocument, &expected)
    );
    for version in [1, 2] {
        assert!(matches!(
            opening.contributor_document(id, Z, version),
            Err(Error::Codec(nacre_codec::Error::UnsupportedVersion {
                expected,
                actual: 3,
            })) if expected == version
        ));
    }
}

#[test]
fn views_decode_openings_under_the_posting_transaction_version() {
    let (base, _) = staged();
    let pool = base.pins().pool;
    let bucket = base.bucket(0).unwrap().len() as u32;
    let history = ExamHistory::new(base);
    let t = trial(500, 501);
    let after = trial(504, 505);
    let mut entries = Vec::new();
    // 1 and 2 are the prepared and active answer profiles, 3 the founding
    // profile. Each decodes only under the version that included it.
    for version in [1u16, 2, 3] {
        let tx = Tx::open(pool, 0, b'Q', 0, 167).with_version(version);
        let ids = [tx.id()];
        let mut branch = history.clone();
        let view = branch
            .record_view(t, &ids, |_| Ok(Some(tx.at(503, 0))))
            .unwrap();
        assert_eq!(view.view().posts(), &ids);
        assert_eq!(view.view().hash(), View::new(pool, &ids).unwrap().hash());
        assert_eq!(view.count(0), Some(bucket + 1));
        entries.push(view.openings()[0].indexed);

        for other in [1u16, 2, 3].into_iter().filter(|&v| v != version) {
            let mut claimed = tx.at(503, 0);
            claimed.tx_version = other;
            let wrong = |error: Error| {
                matches!(
                    error,
                    Error::Codec(nacre_codec::Error::UnsupportedVersion { expected, actual })
                        if expected == other && actual == version
                )
            };
            let mut branch = history.clone();
            let recorded = branch.record_view(t, &ids, |_| Ok(Some(claimed.clone())));
            assert!(wrong(recorded.map(|_| ()).unwrap_err()));
            assert!(branch.view(t).is_none());
            let retired = branch.retire_interrupted(t, 504, &ids, |_| Ok(Some(claimed.clone())));
            assert!(wrong(retired.unwrap_err()));
        }

        // An interrupted trial retires the same entry under the same version.
        let mut interrupted = history.clone();
        interrupted
            .retire_interrupted(t, 504, &ids, |_| Ok(Some(tx.at(503, 0))))
            .unwrap();
        let again = Tx::open(pool, 1, b'Q', 1, 167).with_version(version);
        assert!(matches!(
            interrupted.record_view(after, &[again.id()], |_| Ok(Some(again.at(507, 0)))),
            Err(Error::Invalid("duplicate opening"))
        ));
    }
    // The derived entry depends on the post, not on the Tx version.
    assert!(entries.windows(2).all(|pair| pair[0] == pair[1]));
}

#[test]
fn text_policy_views_record_an_agreed_quota_zero_opening() {
    use nacre_codec::exam::{TEXT_POLICY, TEXT_QUOTAS};
    let base = Catalog::<Fixture>::indexed_fixture(TEXT_POLICY, 7);
    let pool = base.pins().pool;
    assert_eq!(base.quotas()[5], 0);
    assert_eq!(base.bucket(5).map(<[_]>::len), Some(0));
    let mut history = ExamHistory::new(base);
    let t = trial(500, 501);
    let text = Tx::open(pool, 0, b'Q', 0, 167).with_version(3);
    let unpaid = Tx::open(pool, 1, b'W', 5, 160).with_version(3);
    let ids = [text.id(), unpaid.id()];
    let view = history
        .record_view(t, &ids, |id| {
            Ok(Some(if id == ids[0] {
                text.at(503, 0)
            } else {
                unpaid.at(503, 1)
            }))
        })
        .unwrap();
    // Every outcome-0 ID enters the View, merged into its base loss bucket.
    assert_eq!(view.view().posts(), &ids);
    assert_eq!(view.view().hash(), View::new(pool, &ids).unwrap().hash());
    assert_eq!(view.count(0), Some(TEXT_QUOTAS[0] + 7 + 1));
    assert_eq!(view.count(5), Some(1));
    let kinds: Vec<u8> = view
        .openings()
        .iter()
        .map(|post| post.problem.kind)
        .collect();
    assert_eq!(kinds, [0, 5]);
    // A quota-0 kind still adds no draw item.
    let draw = view.draw([5; 32]).unwrap();
    assert_eq!(draw.items().len(), 1000);
    assert!(draw.items().iter().all(|item| item.row.kind != 5));
    // The unsampled addition stays in the novelty history.
    let again = Tx::open(pool, 2, b'W', 5, 160).with_version(3);
    assert!(matches!(
        history.record_view(trial(504, 505), &[again.id()], |_| Ok(Some(
            again.at(507, 0)
        ))),
        Err(Error::Invalid("duplicate opening"))
    ));
}
