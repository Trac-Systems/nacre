// Scored templates admit scorer buffers through live heap accounting, which
// refuses with a typed measurement error without the counting allocator.
#[global_allocator]
static ALLOCATOR: nacre_host::alloc::CountingAllocator = nacre_host::alloc::CountingAllocator;

#[path = "pilot_search/scratch.rs"]
mod scratch;
use scratch::Scratch;

#[path = "../src/mining.rs"]
#[allow(dead_code, reason = "This host test exercises rowless search")]
mod mining;

#[path = "pilot_search/stale.rs"]
mod stale;

#[path = "pilot_search/checked.rs"]
mod checked_search;
use checked_search::signed_transfer;

use std::{
    num::NonZeroUsize,
    path::Path,
    sync::{Mutex, MutexGuard},
    time::Instant,
};

use mining::rowless::RowlessJob;
use nacre_codec::{Decode, Encode, Error, Hash, Network};
use nacre_exam::{CatalogSource, ObjectKey};
use nacre_model::Profile;
use nacre_order::{
    BlockHeader, FullRowlessSearch, WORK_UNAVAILABLE, WorkDatasetKey,
    node::{Coordinator, Failure, Select},
    work_hash,
};
use nacre_replay::{TraceFile, fixture_genesis_objects, live_documents, parse_hash};
use nacre_rules::{GenesisBundle, ParameterTable, PoolCommitments, check_work_digest};

// Full nonce and delay work share the process account. Keep each in-process
// case's reservation and callback lifetime inside the same test lock.
fn lock_work_account() -> MutexGuard<'static, ()> {
    static ACCOUNT: Mutex<()> = Mutex::new(());
    ACCOUNT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Clone, Copy)]
struct Source<'a>(&'a TraceFile);

impl CatalogSource for Source<'_> {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        Ok(self.0.get(key.kind.name(), &key.id).map(|record| {
            assert!(record.wire().len() <= max);
            record.wire().to_vec()
        }))
    }
}

fn check_epoch_selection() {
    let rules = [1; 32];
    let genesis = [2; 32];
    let at_1984 = [3; 32];
    let other_1984 = [4; 32];
    let main = [(0, genesis), (1984, at_1984), (2048, [5; 32])];
    let shared = [(0, genesis), (1984, at_1984), (2048, [6; 32])];
    let changed = [(0, genesis), (1984, other_1984), (2048, [7; 32])];
    let select = |height, rules, branch: &[(u64, Hash)]| {
        WorkDatasetKey::for_child(rules, height, |key_height| {
            branch
                .iter()
                .find_map(|&(height, id)| (height == key_height).then_some(id))
        })
    };
    for height in [1983, 1984, 1985, 2047, 2048] {
        let original = select(height, rules, &main).unwrap();
        assert_eq!(original.ancestor_id(), genesis, "height {height}");
        assert_eq!(select(height, rules, &shared), Ok(original));
        assert_eq!(select(height, rules, &changed), Ok(original));
    }
    for height in [2049, 2050] {
        let original = select(height, rules, &main).unwrap();
        assert_eq!(original.ancestor_id(), at_1984);
        assert_eq!(select(height, rules, &shared), Ok(original));
        let replacement = select(height, rules, &changed).unwrap();
        assert_eq!(replacement.ancestor_id(), other_1984);
        assert_ne!(replacement, original);
        let new_definition = select(height, [8; 32], &main).unwrap();
        assert_eq!(new_definition.ancestor_id(), at_1984);
        assert_ne!(new_definition, original);
        assert_eq!(select(height, rules, &main[..1]), Err(WORK_UNAVAILABLE));
    }
    assert!(matches!(Failure::from(WORK_UNAVAILABLE), Failure::Pending));
}

fn fixture(initial_work: u128) -> (TraceFile, ParameterTable, GenesisBundle) {
    fixture_with_table(
        ParameterTable::private_tiny()
            .with_values(&[(6, "InitialWork", initial_work)])
            .unwrap(),
    )
}

fn fixture_with_table(table: ParameterTable) -> (TraceFile, ParameterTable, GenesisBundle) {
    let repository = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
    let objects = fixture_genesis_objects(repository).unwrap();
    let object = |kind, summary| {
        let id = parse_hash(objects.summary(summary).unwrap().as_str().unwrap()).unwrap();
        objects.get(kind, &id).unwrap().wire()
    };
    let pool =
        PoolCommitments::from_raw(object("Pool", "pool"), object("Suites", "guards")).unwrap();
    let bundle = GenesisBundle::build(
        Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
        1_800_000_000_000,
        Profile::NacreTiny,
        &live_documents(repository).unwrap(),
        &table,
        pool,
    )
    .unwrap();
    (objects, table, bundle)
}

#[test]
fn pilot_miner_full_rowless() {
    let _account = lock_work_account();
    check_epoch_selection();
    let (objects, table, bundle) = fixture(2);
    let open = |dir: &Scratch| {
        Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source(&objects), vec![]).unwrap()
    };
    let builder_dir = Scratch::new();
    let follower_dir = Scratch::new();
    let mut builder = open(&builder_dir);
    let parent = builder.read(Select::Head).unwrap().snapshot();
    let payout = [0x73; 32];
    let time = bundle.genesis.time_ms + 600_000;
    let (template, bound, key) = builder.prepare_empty_block(parent, payout, time).unwrap();
    assert_eq!(bound, parent);
    assert_eq!(key, parent.head.block_id);
    assert_eq!(template.header.len(), 591);
    assert_eq!(&template.header[..2], &[6, 0]);
    assert_eq!(template.body, [6, 0, 0, 0, 0, 0, 0]);
    assert!(template.payloads.is_empty());
    let header = BlockHeader::decode_exact(&template.header).unwrap();
    assert_eq!(header.parent, parent.head.block_id);
    assert_eq!(header.rules, bundle.genesis.rules);
    assert_eq!(header.producer, payout);
    assert_eq!((header.work, header.nonce, header.bond), (2, 0, 0));
    assert!(header.score_auth.is_none());

    let target = 1u64 << 63;
    for value in [target - 1, target, target + 1] {
        let mut digest = [0; 32];
        digest[..8].copy_from_slice(&value.to_le_bytes());
        let observed = check_work_digest(digest, header.work);
        println!(
            "work prefix {value} (u64 LE), expected accepted={}, observed {observed:?}",
            value < target
        );
        assert_eq!(
            observed,
            if value < target {
                Ok(())
            } else {
                Err(Error::InvalidValue("block puzzle"))
            }
        );
    }

    let mut engine = FullRowlessSearch::default();
    let workers = NonZeroUsize::new(4).unwrap();
    let job = RowlessJob::checked(&builder, payout, time).unwrap();
    assert!(
        job.search(&mut engine, u128::MAX, 0, workers)
            .unwrap()
            .is_none()
    );
    for (first, count) in [(u128::MAX - 1, 3), (u128::MAX, 2)] {
        let observed = job.search(&mut engine, first, count, workers);
        println!("nonce range start={first}, count={count} nonces; expected overflow");
        assert!(matches!(
            observed,
            Err(Failure::Encoding(Error::InvalidValue(
                "nonce range overflow"
            )))
        ));
        println!("observed nonce range overflow");
    }

    let identity = WorkDatasetKey::for_child(header.rules, 1, |_| Some(key)).unwrap();
    let mut invalid = header.clone();
    invalid.bond = 1;
    assert!(matches!(
        engine.search(identity, &invalid.encode_to_vec(), 0, 0, workers),
        Err(Error::InvalidValue("mining proof or bond"))
    ));
    let mut invalid = template.header.clone();
    invalid.push(0);
    assert!(matches!(
        engine.search(identity, &invalid, 0, 0, workers),
        Err(Error::InvalidValue("rowless work header length"))
    ));

    // Locate two consecutive nonces with opposite verdicts using the light verifier.
    let first = 0x1020_3040_5060_7080_90a0_b0c0_d0e0_f000u128;
    let light = |nonce| {
        let mut header = header.clone();
        header.nonce = nonce;
        work_hash(&key, &header.encode_to_vec()).unwrap()
    };
    let mut previous = light(first);
    let (nonce, expected_digest) = (first + 1..first + 64)
        .find_map(|nonce| {
            let digest = light(nonce);
            let found = matches!(
                check_work_digest(previous, header.work),
                Err(Error::InvalidValue("block puzzle"))
            ) && check_work_digest(digest, header.work).is_ok();
            previous = digest;
            found.then_some((nonce, digest))
        })
        .expect("tiny template has a miss followed by a hit");
    assert!(
        job.search(&mut engine, nonce - 1, 1, workers)
            .unwrap()
            .is_none()
    );
    let hit = job
        .search(&mut engine, nonce - 1, 2, workers)
        .unwrap()
        .unwrap();
    for (first, count) in [(0, 0), (0, 1), (0, 2), (u128::MAX - 1, 2), (u128::MAX, 1)] {
        let observed = engine
            .search(identity, &template.header, first, count, NonZeroUsize::MIN)
            .unwrap();
        let expected = (0..count).find_map(|offset| {
            let nonce = first + u128::from(offset);
            let digest = light(nonce);
            check_work_digest(digest, header.work)
                .ok()
                .map(|()| (nonce, digest))
        });
        println!(
            "nonce range start={first}, count={count} nonces; light {expected:02x?}, full {observed:02x?}"
        );
        assert_eq!(observed, expected);
    }
    check_parallel_search(&mut engine, identity, &header);
    drop(engine);

    let other_payout = [0x74; 32];
    let (_, _, same_key) = builder
        .prepare_empty_block(parent, other_payout, time)
        .unwrap();
    assert_eq!(same_key, key);
    assert!(matches!(
        hit.complete(&builder, other_payout, time),
        Err(Failure::WrongBranch)
    ));
    assert!(matches!(
        hit.complete(&builder, payout, time + 1),
        Err(Failure::WrongBranch)
    ));
    let (input, digest) = hit.complete(&builder, payout, time).unwrap();
    assert_eq!(digest, expected_digest);
    println!(
        "full/light selected nonce={nonce}, digest={digest:02x?}, header={} B, body={} B",
        input.header.len(),
        input.body.len()
    );
    assert_eq!(&input.header[..575], &template.header[..575]);
    assert_eq!(&input.header[575..], &nonce.to_le_bytes());
    assert_eq!(input.body, template.body);
    assert_eq!(input.payloads, template.payloads);
    let solved = BlockHeader::decode_exact(&input.header).unwrap();
    assert_eq!(solved.nonce, nonce);
    solved.verify_work(&key).unwrap();

    let id = builder.stage(input.clone()).unwrap();
    assert_eq!(id, solved.id());
    builder.follow([]).unwrap();
    let replacement_parent = builder.read(Select::Head).unwrap().snapshot();
    let (_, _, same_key) = builder
        .prepare_empty_block(replacement_parent, payout, time + 600_000)
        .unwrap();
    assert_ne!(replacement_parent, parent);
    assert_eq!(same_key, key);
    assert!(matches!(
        hit.complete(&builder, payout, time),
        Err(Failure::WrongBranch)
    ));

    let mut follower = open(&follower_dir);
    assert_eq!(follower.read(Select::Head).unwrap().snapshot(), parent);
    assert_eq!(follower.stage(input.clone()).unwrap(), id);
    follower.follow([]).unwrap();
    drop(follower);
    let follower = open(&follower_dir);
    let checked = follower.read(Select::Head).unwrap();
    assert_eq!(checked.snapshot(), replacement_parent);
    assert_eq!(checked.header(), Some(&solved));
    assert_eq!(checked.inputs().unwrap().header, input.header);
    assert_eq!(checked.inputs().unwrap().body, input.body);
    assert!(checked.inputs().unwrap().payloads.is_empty());
    assert_eq!(follower.tip().chainwork, u128::from(solved.work));
    assert_eq!(follower.tip().ledger.state().hash(), solved.state);
    assert_eq!(
        follower.tip().ledger.ledger().root(),
        builder.tip().ledger.ledger().root()
    );
    assert_eq!(follower.checkpoint(), builder.checkpoint());
}

fn check_parallel_search(
    engine: &mut FullRowlessSearch,
    identity: WorkDatasetKey,
    header: &BlockHeader,
) {
    let bytes = header.encode_to_vec();
    let (start, expected) = (0..256)
        .step_by(4)
        .find_map(|start| {
            let hits: Vec<_> = (start..start + 4)
                .filter_map(|nonce| {
                    let mut candidate = header.clone();
                    candidate.nonce = nonce;
                    let digest =
                        work_hash(&identity.ancestor_id(), &candidate.encode_to_vec()).unwrap();
                    check_work_digest(digest, header.work)
                        .ok()
                        .map(|()| (nonce, digest))
                })
                .collect();
            if let [hit] = hits.as_slice() {
                Some((start, *hit))
            } else {
                None
            }
        })
        .expect("unique light-verified hit in a four-nonce range");

    // Measure warmed full VMs against a fixed difficult target. All hash
    // callbacks must arrive exactly once, including u128::MAX.
    let mut benchmark = header.clone();
    benchmark.work = 1 << 63;
    let benchmark = benchmark.encode_to_vec();
    let count = 257;
    let first = u128::MAX - u128::from(count - 1);
    let active = engine.worker_count();
    for workers in [1, 2, 4] {
        let workers = NonZeroUsize::new(workers).unwrap();
        assert_eq!(
            engine.search(identity, &bytes, start, 4, workers).unwrap(),
            Some(expected)
        );
        let mut visited = Vec::new();
        let since = Instant::now();
        let result = engine
            .search_while(identity, &benchmark, first, count, workers, |nonce| {
                if let Some(nonce) = nonce {
                    assert_eq!(active(), workers.get());
                    visited.push(nonce);
                }
                true
            })
            .unwrap();
        let elapsed = since.elapsed();
        assert_eq!(result, None);
        assert_eq!(active(), 0);
        assert_eq!(engine.dataset_key(), Some(identity));
        visited.sort_unstable();
        assert_eq!(visited, (first..=u128::MAX).collect::<Vec<_>>());
        eprintln!(
            "{workers} full VMs: {count} hashes in {elapsed:?}, {:.2} hashes/s",
            count as f64 / elapsed.as_secs_f64()
        );
    }
}

#[test]
fn pilot_miner_scored_checked_template() {
    use nacre_replay::{Stage, Traces};

    let _account = lock_work_account();
    check_epoch_selection();
    let tokenizer = std::sync::Arc::new(
        nacre_text::Tokenizer::load(
            std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
                .expect("pinned profile 0 tokenizer directory"),
        )
        .expect("pinned profile 0 tokenizer bundle"),
    );
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let traces = Traces::load(root).unwrap();
    let stage = Stage::MainOne;
    let landing = traces.block(stage, traces.height(stage)).unwrap();
    let payloads = landing.summary["inputs"]["payloads"].as_array().unwrap();
    let [edit] = payloads.as_slice() else {
        panic!("expected one tiny fixture edit");
    };
    let id = parse_hash(edit.as_str().unwrap()).unwrap();
    let edit = traces.get(stage, "EditPayload", &id).unwrap().wire();
    check_carried_search(tokenizer, edit);
}

fn check_carried_search(tokenizer: std::sync::Arc<nacre_text::Tokenizer>, edit: &[u8]) {
    use mining::lifecycle::{MiningWork, WorkFailure};
    use nacre_codec::{HashContext, Reader, h};
    use nacre_crypto::{HybridSecretKey, SigningPurpose};
    use nacre_exam::{Catalog, CatalogPins, ExamHistory, ExamTrial};
    use nacre_ledger::{
        AuthRule, AuthorityContent, Outcome, Proof, SignedTx, Signer, SigningContext,
    };
    use nacre_order::{
        CheckedWorkRequest, CheckedWorkTemplate, DelayProof, DrawInput, OrderParameters,
        TrialHeights, TrialProof, WorkSearchBudget,
        node::{Check, Omission, ScoredBudget, TransactionBudget},
    };
    use nacre_rules::{
        admission::{CommitmentCore, stamp_passes},
        trials::{RevealCore, TrainingContext, hiding_preimage},
    };
    use std::{collections::BTreeMap, time::Duration};

    // Mature rowless producer pay supplies disposable transaction balances.
    // The tiny run funds both grants from those payments at the minimum byte rate.
    let table = ParameterTable::private_tiny()
        .with_values(&[
            (6, "InitialWork", 2),
            (6, "InitialTarget", 800_000_000),
            (6, "TrialBlocks", 36),
            (7, "Maturity", 25),
            (7, "FreeTrial", 16),
        ])
        .unwrap();
    let (objects, table, bundle) = fixture_with_table(table);
    let genesis = &bundle.genesis;
    let source = Source(&objects);
    let open = |dir: &Scratch| {
        Coordinator::open(
            &dir.0,
            &bundle,
            &table,
            tokenizer.clone(),
            source,
            vec![],
            Check::All,
        )
        .unwrap()
    };
    let dir = Scratch::new();
    let follower_dir = Scratch::new();
    let mut builder = open(&dir);
    let mut follower = open(&follower_dir);
    let sender_key = HybridSecretKey::from_seeds(&[0x41; 32], &[0x42; 32]).unwrap();
    let trainers = [(0x49, 0x4a), (0x43, 0x44), (0x4b, 0x4c)]
        .map(|(left, right)| HybridSecretKey::from_seeds(&[left; 32], &[right; 32]).unwrap());
    let auth_rule = |key: &HybridSecretKey| AuthRule::Single(Box::new(key.public_key().unwrap()));
    let account = |key| h(HashContext::Account, &auth_rule(key).encode_to_vec());
    let sender = account(&sender_key);
    let payout = sender;
    let start = 19;
    let parameters = OrderParameters::from_table(&table).unwrap();
    let schedule = TrialHeights::new(&parameters, 0, start).unwrap();
    let time = |height| {
        genesis.time_ms + height * u64::try_from(table.value(6, "BlockMillis").unwrap()).unwrap()
    };
    let advance = |builder: &mut Coordinator<_>,
                   follower: &mut Coordinator<_>,
                   input: nacre_order::node::BlockInput| {
        let header = BlockHeader::decode_exact(&input.header).unwrap();
        assert_eq!(header.work, 2);
        assert_eq!(builder.stage(input.clone()).unwrap(), header.id());
        builder.follow([]).unwrap();
        assert_eq!(follower.stage(input).unwrap(), header.id());
        follower.follow([]).unwrap();
        header.id()
    };
    for height in 1..start {
        let parent = builder.read(Select::Head).unwrap().snapshot();
        let (mut input, _, key) = builder
            .prepare_empty_block(parent, sender, time(height))
            .unwrap();
        solve_fixture_work(&mut input, key);
        advance(&mut builder, &mut follower, input);
    }
    let pin = builder.read(Select::Head).unwrap();
    let wire = pin.training_wire(start).unwrap();
    let attempt = wire.attempt;
    let net = attempt.net;
    let context = TrainingContext {
        net: (net.network_id(), net.fork_id()),
        anchor: attempt.anchor,
        start,
        trial: attempt.trial,
    };
    let salt = [0x59; 32];
    let edits = checked_search::check_rank_boundary(edit, &wire.edit, &table);
    let edit = edits[1].as_slice();
    let parsed = nacre_edit::EditPayload::decode(edit, &wire.edit).unwrap();
    let declaration = parsed
        .declaration(start - 1, &wire.edit)
        .unwrap()
        .encode(&wire.edit)
        .unwrap();
    let bits =
        u32::try_from(table.value(6, "StampBits").unwrap() + table.value(6, "FreeBits").unwrap())
            .unwrap();
    let authority = |trainer: &HybridSecretKey, purpose: SigningPurpose, bytes: &[u8]| {
        let signing =
            SigningContext::from_core(net, purpose, purpose.signer_role(), bytes).unwrap();
        AuthorityContent {
            signer: Signer::Master,
            initial: Some(auth_rule(trainer)),
            proof: Proof::new(vec![trainer.sign(signing.message()).unwrap()]).unwrap(),
        }
        .to_nbe(wire.authority.caps)
        .unwrap()
    };
    let payload_ids = edits.each_ref().map(|raw| h(HashContext::EditPayload, raw));
    let registrations: [_; 3] = std::array::from_fn(|index| {
        let trainer = &trainers[index];
        let author = account(trainer);
        let mut commitment = CommitmentCore {
            context,
            rules: genesis.rules,
            pool: genesis.pool,
            author,
            payer: author,
            hidden: h(
                HashContext::CommitHide,
                &hiding_preimage(context, author, salt, payload_ids[index]),
            ),
            bounty: None,
            expected: Some(genesis.zero_model),
            declaration: &declaration,
            fee: 0,
            stamp: 0,
        };
        let mut signed = loop {
            let bytes = commitment.wire();
            if stamp_passes(&bytes, bits) {
                break bytes;
            }
            commitment.stamp = commitment.stamp.checked_add(1).unwrap();
        };
        signed.extend(authority(trainer, SigningPurpose::CommitSign, &signed));
        signed.push(0);
        signed
    });
    let wires = registrations.each_ref().map(Vec::as_slice);
    let framing_probe = CheckedWorkTemplate::prepare(
        &builder,
        pin.snapshot(),
        sender,
        time(start),
        CheckedWorkRequest::Transactions {
            registrations: &wires,
            transactions: &[&[1, 0, 7]],
        },
    )
    .unwrap()
    .unwrap();
    let (mut input, _, key, mut registered) = builder
        .prepare_registration_block(pin.snapshot(), sender, time(start), wires)
        .unwrap();
    let commits = registrations
        .each_ref()
        .map(|wire| h(HashContext::Commit, wire));
    let mut expected = commits;
    expected.sort();
    registered.sort();
    assert_eq!(registered, expected);
    assert_eq!(input.header, framing_probe.header().encode_to_vec());
    assert_eq!(
        framing_probe.transactions().omitted,
        [(0, Omission::Framing)]
    );
    solve_fixture_work(&mut input, key);
    advance(&mut builder, &mut follower, input);
    let mut draw_block = None;
    let mut configured_grant = None;
    for height in start + 1..schedule.b {
        if height == schedule.b - 1 {
            let (input, receipts, grant_id) = checked_search::mine_ordinary_registration(
                &builder,
                &sender_key,
                time(height),
                edit,
            );
            let id = advance(&mut builder, &mut follower, input.clone());
            drop(follower);
            follower = open(&follower_dir);
            let reopened = follower.read(Select::Head).unwrap();
            assert_eq!(reopened.at().block_id, id);
            assert_eq!(reopened.receipts(), receipts);
            assert_eq!(reopened.inputs().unwrap().header, input.header);
            assert_eq!(reopened.inputs().unwrap().body, input.body);
            let ledger = reopened.ledger().ledger();
            assert!(ledger.session(sender, 0).unwrap().is_some());
            assert_eq!(ledger.mining_grant(sender).unwrap().unwrap().id, grant_id);
            assert_eq!(ledger.root(), builder.tip().ledger.ledger().root());
            configured_grant = Some(grant_id);
            continue;
        }
        let parent = builder.read(Select::Head).unwrap().snapshot();
        let (mut input, _, key) = builder
            .prepare_empty_block(parent, sender, time(height))
            .unwrap();
        solve_fixture_work(&mut input, key);
        let id = advance(&mut builder, &mut follower, input);
        if height == schedule.s {
            draw_block = Some(id);
        }
    }
    let draw_block = draw_block.unwrap();
    let (delay, seed) = DelayProof::generate(
        &DrawInput {
            network: net.network_id(),
            fork: net.fork_id(),
            s: schedule.s,
            block_id: draw_block,
        },
        &parameters,
    )
    .unwrap();
    let seed = seed.hash();
    let catalog = Catalog::stage(
        CatalogPins {
            pool: genesis.pool,
            suites: genesis.guards,
            tokenizer: genesis.tokenizer,
        },
        &tokenizer,
        &mut Source(&objects),
    )
    .unwrap();
    let draw = ExamHistory::new(catalog)
        .record_view(
            ExamTrial {
                anchor: context.anchor,
                start,
                trial: context.trial,
                draw_height: schedule.s,
            },
            &[],
            |_| Ok(None),
        )
        .unwrap()
        .draw(seed)
        .unwrap()
        .hash();
    let proof = TrialProof {
        anchor: context.anchor,
        start,
        trial: context.trial,
        draw_height: schedule.s,
        draw_block,
        seed,
        delay,
    };
    let openings: [_; 3] = std::array::from_fn(|index| {
        let trainer = &trainers[index];
        let mut opening = RevealCore {
            context,
            commit: commits[index],
            author: account(trainer),
            draw,
            salt,
            payload: payload_ids[index],
            length: edits[index].len() as u64,
            signals: 0,
        }
        .wire();
        opening.extend(authority(trainer, SigningPurpose::RevealSign, &opening));
        opening
    });
    let reveals = [openings[1].as_slice()];
    let payload = payload_ids[1];
    let payloads = BTreeMap::from([(payload, edit.to_vec())]);
    let head = builder.read(Select::Head).unwrap();
    let parent = head.snapshot();
    let balance = head
        .ledger()
        .ledger()
        .account(sender)
        .unwrap()
        .unwrap()
        .balance;
    assert!(balance >= 1_000_000, "mature fixture balance {balance}");
    let success = signed_transfer(net, sender, &sender_key, 2, schedule.b, 200_000);
    let revert = signed_transfer(net, sender, &sender_key, 3, schedule.b, balance * 2);
    let signed_id = |raw: &[u8]| {
        SignedTx::read(&mut Reader::new(raw), wire.authority)
            .unwrap()
            .sibling_frame(net, schedule.b)
            .unwrap()
            .id
    };
    let gap = signed_transfer(net, sender, &sender_key, 9, schedule.b, 200_000);
    let wires = [&[1, 0, 7][..], &revert, &gap, &success];
    let request = |transactions, payloads, budget| CheckedWorkRequest::Scored {
        trial: &proof,
        signed: &reveals,
        payloads,
        transactions,
        budget,
    };
    let scored = |transactions| request(transactions, &payloads, None);
    let deadline = Instant::now() + Duration::from_secs(1_200);
    let budget = WorkSearchBudget {
        dataset_bytes: u64::MAX,
        scratch_bytes: u64::MAX,
        attempts: 2,
        deadline,
    };
    let time = time(schedule.b);
    let ordinary_request = CheckedWorkRequest::Transactions {
        registrations: &[],
        transactions: &wires,
    };
    let ordinary = CheckedWorkTemplate::prepare(&builder, parent, payout, time, ordinary_request)
        .unwrap()
        .unwrap();
    assert_eq!(ordinary.header().item_count, 0);
    assert_eq!(ordinary.header().tx_count, 2);
    let model = builder.model().unwrap();
    let manifest = model.manifest();
    let stats = manifest.stats();
    assert!(parsed.operations.iter().all(|op| op.change().is_none()));
    let score_limits = ScoredBudget {
        entries: reveals.len(),
        signed_bytes: reveals.iter().map(|wire| wire.len()).sum(),
        detached_bytes: edit.len() as u128,
        attempts: 1,
        scratch_bytes: 2 * stats.encoded_bytes
            + stats.parameters * 4
            + nacre_store::distinct_chunk_bytes(manifest).unwrap(),
    };
    let transaction_limits = TransactionBudget {
        entries: wires.len(),
        bytes: wires.iter().map(|wire| wire.len()).sum(),
    };
    let budgeted = |score, transactions| {
        CheckedWorkTemplate::prepare(
            &builder,
            parent,
            payout,
            time,
            request(&wires, &payloads, Some((score, transactions))),
        )
    };
    for (limits, resource) in [
        (
            ScoredBudget {
                entries: 0,
                ..score_limits
            },
            "signed reveal intake",
        ),
        (
            ScoredBudget {
                signed_bytes: score_limits.signed_bytes - 1,
                ..score_limits
            },
            "signed reveal intake",
        ),
        (
            ScoredBudget {
                detached_bytes: score_limits.detached_bytes - 1,
                ..score_limits
            },
            "detached reveal bytes",
        ),
        (
            ScoredBudget {
                attempts: 0,
                ..score_limits
            },
            "scoring attempts",
        ),
        (
            ScoredBudget {
                scratch_bytes: score_limits.scratch_bytes - 1,
                ..score_limits
            },
            "scored model scratch",
        ),
    ] {
        assert!(
            matches!(budgeted(limits, transaction_limits), Err(Failure::StagingCapacity(at)) if at == resource)
        );
    }
    for (limits, resource) in [
        (
            TransactionBudget {
                entries: transaction_limits.entries - 1,
                ..transaction_limits
            },
            "transaction queue entries",
        ),
        (
            TransactionBudget {
                bytes: transaction_limits.bytes - 1,
                ..transaction_limits
            },
            "transaction queue bytes",
        ),
    ] {
        assert!(
            matches!(budgeted(score_limits, limits), Err(Failure::StagingCapacity(at)) if at == resource)
        );
    }
    let checked = budgeted(score_limits, transaction_limits)
        .unwrap()
        .expect("full check with carried transactions");
    let rank_variant = |index: usize| {
        CheckedWorkTemplate::prepare(
            &builder,
            parent,
            payout,
            time,
            CheckedWorkRequest::Scored {
                trial: &proof,
                signed: &[&openings[index]],
                payloads: &BTreeMap::from([(payload_ids[index], edits[index].clone())]),
                transactions: &wires,
                budget: None,
            },
        )
    };
    let below = rank_variant(0)
        .unwrap()
        .expect("rank below one unit replays");
    assert_eq!(below.header().model, checked.header().model);
    assert_eq!(below.header().gain, checked.header().gain);
    assert!(matches!(
        rank_variant(2),
        Err(Failure::Edit(nacre_edit::Error::Limit("LowRankAdd rank")))
    ));
    eprintln!(
        "checked production accepted ranks 63 and 64 and refused rank 65 at the fixture's live rank limit"
    );
    let slack = budgeted(
        ScoredBudget {
            entries: score_limits.entries + 1,
            signed_bytes: score_limits.signed_bytes + 1,
            detached_bytes: score_limits.detached_bytes + 1,
            attempts: score_limits.attempts + 1,
            scratch_bytes: score_limits.scratch_bytes + 1,
        },
        TransactionBudget {
            entries: transaction_limits.entries + 1,
            bytes: transaction_limits.bytes + 1,
        },
    )
    .unwrap()
    .expect("same template with one unit of slack");
    assert_eq!(slack.header(), checked.header());
    assert_eq!(slack.transactions(), checked.transactions());
    drop(model);
    let mut invalid_payload = payloads.clone();
    invalid_payload.get_mut(&payload).unwrap()[0] ^= 1;
    assert!(matches!(
        CheckedWorkTemplate::prepare(
            &builder,
            parent,
            payout,
            time,
            request(&wires, &invalid_payload, None)
        ),
        Err(Failure::Pending)
    ));
    assert_eq!(
        (checked.header().item_count, checked.header().tx_count),
        (1544, 2)
    );
    assert_eq!(checked.header().nonce, 0);
    assert_eq!(checked.header().bond, 0);
    assert!(checked.header().score_auth.is_none());
    assert_eq!(checked.header().parent, parent.head.block_id);
    assert_eq!(checked.header().rules, genesis.rules);
    assert_eq!(checked.header().producer, payout);
    assert_eq!(checked.binding().1.ancestor_id(), genesis.hash());
    let outcome = checked.transactions();
    let tips = outcome
        .receipts
        .iter()
        .map(|receipt| receipt.tip)
        .sum::<u128>();
    assert!(tips > 0);
    let required = nacre_ledger::SettlementParameters::from_checked_table(&table.encode_to_vec())
        .unwrap()
        .mining
        .required(head.ledger().next_improvement_subsidy().unwrap(), tips)
        .unwrap();
    assert_eq!(checked.required_bond(), required);
    assert_eq!(outcome.included, [signed_id(&success), signed_id(&revert)]);
    assert_eq!(
        outcome.omitted,
        [(0, Omission::Framing), (2, Omission::Inclusion)]
    );
    assert_eq!(
        outcome
            .receipts
            .iter()
            .map(|r| r.outcome)
            .collect::<Vec<_>>(),
        [Outcome::Success, Outcome::Reverted(0)]
    );
    let mut host = MiningWork::new(payout, configured_grant);
    host.start(&builder).unwrap();
    let workers = NonZeroUsize::new(4).unwrap();
    let bytes = checked.header().encode_to_vec();
    let key = checked.binding().1;
    let mut raw = FullRowlessSearch::default();
    let mut longer = bytes.clone();
    longer.push(0);
    let length = BlockHeader::MIN_ENCODED_LEN;
    for (wire, expected) in [
        (
            &bytes[..length - 1],
            Err(Error::InvalidValue("checked work header length")),
        ),
        (bytes.as_slice(), Ok(checked.header().clone())),
        (
            longer.as_slice(),
            Err(Error::InvalidValue("checked work header length")),
        ),
    ] {
        assert_eq!(checked.fixture_check_header(wire), expected);
    }
    let mut with_nonce = checked.header().clone();
    for nonce in [0, 1, u128::MAX] {
        with_nonce.nonce = nonce;
        assert_eq!(
            checked.fixture_check_header(&with_nonce.encode_to_vec()),
            if nonce == 0 {
                Ok(with_nonce.clone())
            } else {
                Err(Error::InvalidValue("checked work header"))
            },
        );
    }
    for bad in [&bytes[..590], &longer] {
        assert!(matches!(
            raw.search(key, bad, 0, 0, workers),
            Err(Error::InvalidValue("rowless work header length"))
        ));
    }
    assert_eq!(bytes.len(), 591);
    assert!(matches!(
        raw.search(key, &bytes, 0, 0, workers),
        Err(Error::InvalidValue("rowless work header"))
    ));
    let mut backed = checked.header().clone();
    backed.bond = 1;
    assert_eq!(
        checked.fixture_check_header(&backed.encode_to_vec()),
        Err(Error::InvalidValue("mining proof or bond")),
    );
    assert!(matches!(
        raw.search(key, &backed.encode_to_vec(), 0, 0, workers),
        Err(Error::InvalidValue("mining proof or bond"))
    ));
    let target = 1u64 << 63;
    for prefix in [target - 1, target, target + 1] {
        let mut digest = [0; 32];
        digest[..8].copy_from_slice(&prefix.to_le_bytes());
        assert_eq!(
            check_work_digest(digest, checked.header().work).is_ok(),
            prefix < target
        );
    }
    check_keyless_capacity(&table);
    let account = checked_search::Account::measure(builder.mining_work_budget());
    check_search_refusals(&builder, &host, &checked, budget, &account);
    checked_search::queue_deadline(&builder, &mut host, &checked, &account);
    checked_search::cancel_cold_setup(&builder, &mut host, &checked, &account);

    // Warm the scope with a transaction-bearing ordinary template, then use
    // the same full dataset for scored work.
    let cold = WorkSearchBudget {
        dataset_bytes: DATASET_BYTES,
        scratch_bytes: CACHE_BYTES,
        ..budget
    };
    let light = |template: &CheckedWorkTemplate, nonce| {
        let mut header = template.header().clone();
        header.nonce = nonce;
        let digest = work_hash(&genesis.hash(), &header.encode_to_vec()).unwrap();
        check_work_digest(digest, header.work)
            .ok()
            .map(|()| (nonce, digest))
    };
    let known_hit = |template: &CheckedWorkTemplate| {
        (0..=u128::MAX)
            .find_map(|nonce| light(template, nonce))
            .expect("tiny work range contains a light-verified hit")
    };
    let ticket = host
        .checked_nonce(&builder, ordinary.clone(), cold)
        .unwrap();
    let pending = ticket
        .search(known_hit(&ordinary).0, 1, workers, |_| {})
        .unwrap();
    account.assert_released(Some(key));
    let (ordinary_input, _) = host
        .complete_checked_nonce(&builder, pending, &ordinary)
        .unwrap()
        .unwrap();
    assert_eq!(
        BlockHeader::decode_exact(&ordinary_input.header)
            .unwrap()
            .tx_count,
        2
    );
    account.assert_released(Some(key));
    checked_search::warm_limits(&builder, &host, &checked, budget, &account);

    let one = NonZeroUsize::MIN;
    for (first, count, scratch_bytes, attempts) in [
        (u128::MAX, 0, VM_BYTES, 0),
        (0, 1, VM_BYTES, 1),
        (0, 2, VM_BYTES, 2),
        (0, 2, VM_BYTES + 1, 3),
        (u128::MAX - 1, 2, VM_BYTES, 2),
        (u128::MAX, 1, VM_BYTES + 1, 2),
    ] {
        let expected = (0..count).find_map(|i| light(&checked, first + u128::from(i)));
        let ticket = host
            .checked_nonce(
                &builder,
                checked.clone(),
                WorkSearchBudget {
                    dataset_bytes: DATASET_BYTES + 1,
                    scratch_bytes,
                    attempts,
                    ..budget
                },
            )
            .unwrap();
        let scope = ticket.scope.clone();
        let pending = ticket.search(first, count, one, |_| {}).unwrap();
        account.assert_released(Some(key));
        let actual = host
            .complete_checked_nonce(&builder, pending, &checked)
            .unwrap();
        assert_eq!(
            actual.map(|(input, digest)| {
                assert_eq!(input.header[..575], bytes[..575]);
                (
                    BlockHeader::decode_exact(&input.header).unwrap().nonce,
                    digest,
                )
            }),
            expected,
            "start {first}, count {count}"
        );
        assert_eq!(scope.active_workers(), [0; 2]);
        assert_eq!(scope.dataset_key(), Some(key));
        account.assert_released(Some(key));
    }
    let (nonce, expected_digest) = known_hit(&checked);

    // A changed set and execution order cannot release a hit from this template.
    let swapped_first = signed_transfer(net, sender, &sender_key, 2, schedule.b, balance * 2);
    let swapped_second = signed_transfer(net, sender, &sender_key, 3, schedule.b, 200_000);
    let reordered = [swapped_first.as_slice(), swapped_second.as_slice()];
    let reordered =
        CheckedWorkTemplate::prepare(&builder, parent, payout, time, scored(&reordered))
            .unwrap()
            .unwrap();
    let changed_time =
        CheckedWorkTemplate::prepare(&builder, parent, payout, time + 1, scored(&wires))
            .unwrap()
            .unwrap();
    let changed_payout =
        CheckedWorkTemplate::prepare(&builder, parent, [0x74; 32], time, scored(&wires))
            .unwrap()
            .unwrap();
    for changed in [&reordered, &changed_time, &changed_payout, &ordinary] {
        let ticket = host
            .checked_nonce(&builder, checked.clone(), budget)
            .unwrap();
        let pending = ticket.search(nonce, 1, one, |_| {}).unwrap();
        account.assert_released(Some(key));
        assert!(matches!(
            host.complete_checked_nonce(&builder, pending, changed),
            Err(WorkFailure::Stale)
        ));
        account.assert_released(Some(key));
    }
    let ticket = host
        .checked_nonce(&builder, checked.clone(), budget)
        .unwrap();
    let empty = ticket.search(nonce, 0, one, |_| {}).unwrap();
    account.assert_released(Some(key));
    assert!(matches!(
        host.complete_checked_nonce(&builder, empty, &changed_time),
        Err(WorkFailure::Stale)
    ));
    account.assert_released(Some(key));

    checked_search::switch_active_key(&builder, &mut host, &checked, budget, &account, |host| {
        let status = host.status(&builder).unwrap();
        assert_eq!(
            status.node.candidate.mode,
            Some(nacre_order::node::MiningMode::Full)
        );
        assert_eq!(status.node.candidate.required, Some(required));
        assert_eq!(status.node.candidate.bond, Some(0));
        assert_eq!(status.signing, mining::lifecycle::SigningState::Locked);
        assert_eq!(status.node.warning, Some("unavailable"));
        assert_eq!(status.node.grant.usable_bond, 0);
    });

    let ticket = host
        .checked_nonce(
            &builder,
            checked.clone(),
            WorkSearchBudget {
                dataset_bytes: DATASET_BYTES + 1,
                scratch_bytes: CACHE_BYTES + 1,
                ..budget
            },
        )
        .unwrap();
    let scope = ticket.scope.clone();
    let pending = ticket.search(nonce, 1, workers, |_| {}).unwrap();
    account.assert_released(Some(key));
    let same_order = [success.as_slice(), revert.as_slice()];
    let same_order =
        CheckedWorkTemplate::prepare(&builder, parent, payout, time, scored(&same_order))
            .unwrap()
            .unwrap();
    let (input, digest) = host
        .complete_checked_nonce(&builder, pending, &same_order)
        .unwrap()
        .unwrap();
    assert_eq!(digest, expected_digest);
    assert_eq!(digest, work_hash(&genesis.hash(), &input.header).unwrap());
    assert_eq!(
        &input.header[..575],
        &checked.header().encode_to_vec()[..575]
    );
    assert_eq!(input.payloads, payloads);
    account.assert_released(Some(key));
    let ticket = host
        .checked_nonce(&builder, checked.clone(), budget)
        .unwrap();
    let late = ticket.search(nonce, 1, one, |_| {}).unwrap();
    account.assert_released(Some(key));
    let id = advance(&mut builder, &mut follower, input);
    assert!(matches!(
        host.complete_checked_nonce(&builder, late, &checked),
        Err(WorkFailure::Stale)
    ));
    account.assert_released(scope.dataset_key());
    host.refresh(&builder).unwrap();
    assert_eq!(scope.active_workers(), [0; 2]);
    assert_eq!(scope.dataset_key(), None);
    // The new parent uses the same dataset. Only its charge survives refresh.
    account.assert_released(Some(key));
    host.stop();
    account.assert_released(None);
    drop(follower);
    let follower = open(&follower_dir);
    let actual = follower.read(Select::Head).unwrap();
    let built = builder.read(Select::Head).unwrap();
    assert_eq!(actual.at().block_id, id);
    assert_eq!(actual.receipts(), outcome.receipts);
    assert_eq!(actual.receipts(), built.receipts());
    assert_eq!(
        actual.inputs().unwrap().header,
        built.inputs().unwrap().header
    );
    assert_eq!(actual.inputs().unwrap().body, built.inputs().unwrap().body);
    assert_eq!(
        actual.inputs().unwrap().payloads,
        built.inputs().unwrap().payloads
    );
    assert_eq!(
        actual.ledger().ledger().root(),
        built.ledger().ledger().root()
    );
    assert_eq!(actual.ledger().state(), built.ledger().state());
    assert_eq!(actual.trial_starts(), built.trial_starts());
    for start in actual.trial_starts() {
        assert_eq!(actual.trial(start).unwrap(), built.trial(start).unwrap());
    }
    assert_eq!(follower.tip().delivery, builder.tip().delivery);
    assert_eq!(
        follower.tip().capacity.exponents(),
        builder.tip().capacity.exponents()
    );
    assert_eq!(
        follower.tip().budget().total_work(),
        builder.tip().budget().total_work()
    );
    assert_eq!(follower.tip().chainwork, builder.tip().chainwork);
    assert_eq!(
        follower.model().unwrap().manifest(),
        builder.model().unwrap().manifest()
    );
    assert_eq!(follower.checkpoint(), builder.checkpoint());
    let checks = follower.budget_status(None).unwrap();
    assert_eq!(checks.mode, nacre_rules::grants::ScoreMode::FullCheck);
    assert_eq!(checks.checks.unwrap().checked_rows, Some(1544));
}

fn solve_fixture_work(input: &mut nacre_order::node::BlockInput, key: Hash) {
    let mut header = BlockHeader::decode_exact(&input.header).unwrap();
    loop {
        match header.verify_work(&key) {
            Ok(()) => break,
            Err(Error::InvalidValue("block puzzle")) => header.nonce += 1,
            Err(error) => panic!("fixture light work: {error}"),
        }
    }
    input.header = header.encode_to_vec();
}

// Native requirements pinned by the RandomX engine's resource accounting.
const DATASET_BYTES: u64 = 2_181_038_016;
const CACHE_BYTES: u64 = 268_500_992;
const VM_BYTES: u64 = 2_162_688;

fn check_search_refusals<S: CatalogSource, D: Clone>(
    node: &Coordinator<S, D>,
    host: &mining::lifecycle::MiningWork,
    checked: &nacre_order::CheckedWorkTemplate,
    budget: nacre_order::WorkSearchBudget,
    account: &checked_search::Account<'_>,
) {
    use mining::lifecycle::WorkFailure;
    use nacre_host::Request;
    use nacre_order::WorkSearchBudget;

    let one = NonZeroUsize::MIN;
    for (limits, resource) in [
        (
            WorkSearchBudget {
                dataset_bytes: DATASET_BYTES - 1,
                ..budget
            },
            "nonce dataset bytes",
        ),
        (
            WorkSearchBudget {
                scratch_bytes: CACHE_BYTES - 1,
                ..budget
            },
            "nonce scratch bytes",
        ),
        (
            WorkSearchBudget {
                attempts: 1,
                ..budget
            },
            "nonce attempts",
        ),
        (
            WorkSearchBudget {
                deadline: Instant::now(),
                ..budget
            },
            "nonce search time",
        ),
    ] {
        let ticket = host.checked_nonce(node, checked.clone(), limits).unwrap();
        let scope = ticket.scope.clone();
        let result = ticket.search(0, 2, one, |_| panic!("refused work reached VM"));
        assert!(
            matches!(result, Err(WorkFailure::Node(Failure::StagingCapacity(at))) if at == resource)
        );
        assert_eq!(scope.active_workers(), [0; 2]);
        assert_eq!(scope.dataset_key(), None);
        account.assert_released(None);
    }
    let ticket = host.checked_nonce(node, checked.clone(), budget).unwrap();
    assert!(matches!(
        ticket.search(u128::MAX, 2, one, |_| panic!("overflow reached VM")),
        Err(WorkFailure::Node(Failure::Encoding(Error::InvalidValue(
            "nonce range overflow"
        ))))
    ));
    account.assert_released(None);

    // Hold all worker slots in the same process account. No engine can be
    // started until the competing reservation is released.
    let competing = Request {
        fixed_bytes: 0,
        setup_bytes: 0,
        workers: NonZeroUsize::MAX,
        max_buffers: 0,
        bytes_per_buffer: 0,
    };
    let charge = node
        .mining_work_budget()
        .try_reserve(&competing)
        .unwrap()
        .unwrap();
    let ticket = host.checked_nonce(node, checked.clone(), budget).unwrap();
    let scope = ticket.scope.clone();
    assert!(matches!(
        ticket.search(0, 1, one, |_| panic!("unavailable VM ran")),
        Err(WorkFailure::Node(Failure::Pending))
    ));
    assert_eq!(scope.active_workers(), [0; 2]);
    assert_eq!(scope.dataset_key(), None);
    drop(charge);
    account.assert_released(None);
}

fn check_keyless_capacity(table: &ParameterTable) {
    use nacre_rules::grants::{GrantError, ScoreMode, ScoreShape, score_mode};

    let terms = nacre_ledger::SettlementParameters::from_checked_table(&table.encode_to_vec())
        .unwrap()
        .mining;
    let limit = terms.unbonded_budget;
    let shape = ScoreShape {
        comparisons: 1,
        within_one_unit: true,
        full_check_work: limit,
    };
    for work in [limit - 1, limit, limit + 1] {
        assert_eq!(
            score_mode(
                terms,
                ScoreShape {
                    full_check_work: work,
                    ..shape
                },
                0,
                false,
                0,
                0
            ),
            if work <= limit {
                Ok(ScoreMode::FullCheck)
            } else {
                Err(GrantError::ScoreMode)
            }
        );
    }
    assert_eq!(
        score_mode(
            terms,
            ScoreShape {
                comparisons: 0,
                ..shape
            },
            0,
            false,
            0,
            0
        ),
        Ok(ScoreMode::Rowless)
    );
    assert_eq!(
        score_mode(
            terms,
            ScoreShape {
                comparisons: 2,
                ..shape
            },
            0,
            false,
            0,
            0
        ),
        Err(GrantError::ScoreMode)
    );
    assert_eq!(
        score_mode(
            terms,
            ScoreShape {
                within_one_unit: false,
                ..shape
            },
            0,
            false,
            0,
            0
        ),
        Err(GrantError::ScoreMode)
    );
}
