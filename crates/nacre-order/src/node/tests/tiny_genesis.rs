use super::*;
use nacre_codec::{Network, merkle_root};
use nacre_ledger::AuthorityContent;
use nacre_model::Profile;
use nacre_rules::{GenesisBundle, PoolCommitments};
use nacre_rules::{
    admission::CommitmentCore,
    trials::{RevealCore, hiding_preimage},
};

#[path = "../../../../nacre/src/mining.rs"]
pub(super) mod mining;

use mining as work;

#[path = "../../../../nacre/src/mining/grant.rs"]
mod grant;

#[path = "../../../../nacre/src/mining/signer.rs"]
#[allow(dead_code, reason = "The fixture has no private CLI signer directory")]
pub(super) mod signer;

#[derive(Clone)]
pub(super) struct CatalogFixture;

pub(super) fn objects() -> &'static nacre_replay::TraceFile {
    static DATA: OnceLock<nacre_replay::TraceFile> = OnceLock::new();
    DATA.get_or_init(|| {
        nacre_replay::fixture_genesis_objects(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
            .unwrap()
    })
}

impl CatalogSource for CatalogFixture {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        Ok(objects().get(key.kind.name(), &key.id).map(|record| {
            assert!(record.wire().len() <= max);
            record.wire().to_vec()
        }))
    }
}

type TinyNode = Coordinator<CatalogFixture, Fixture>;

pub(super) fn genesis(table: &ParameterTable) -> GenesisBundle {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let documents = nacre_replay::live_documents(&repo).unwrap();
    let pool_id =
        parse_hash("33ddf94a552d2ec0eaa9ef94740966382c772ab01f72f4213502a57950fa7c70").unwrap();
    let guards_id =
        parse_hash("576572a7b6a6dc04b09f724605a40137791f6934d7bdd745b8783f0fd8253f7c").unwrap();
    let pool = PoolCommitments::from_raw(
        objects().get("Pool", &pool_id).unwrap().wire(),
        objects().get("Suites", &guards_id).unwrap().wire(),
    )
    .unwrap();
    GenesisBundle::build(
        Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
        1_800_000_000_000,
        Profile::NacreTiny,
        &documents,
        table,
        pool,
    )
    .unwrap()
}

pub(super) fn node(dir: &Temp, table: &ParameterTable) -> TinyNode {
    Coordinator::fixture(
        &dir.0,
        &genesis(table).genesis,
        table,
        CatalogFixture,
        vec![],
    )
    .unwrap()
}

fn stopped(payout: Hash, grant: Hash) -> MiningObservation<'static> {
    MiningObservation {
        payout,
        configured: Some(grant),
        activity: MiningActivity::Stopped,
    }
}

fn next<S: CatalogSource + Clone>(
    node: &mut Coordinator<S, Fixture>,
    parent: Hash,
    producer: Hash,
    txs: &[Vec<u8>],
) -> Hash {
    let input = payment(node, parent, producer, txs).unwrap();
    node.stage(input).unwrap()
}

/// A follower assembles a peer's child of any interior checked block from
/// that block's prefix: a heavier branch forking 1, 2 or 5 blocks below the
/// selected tip is checked and selected, rolling back to the fork point. A
/// lighter one is checked and stays unselected. Assembling a child the
/// cursor already passed stays stale and opens no copy.
#[test]
fn forks_below_the_tip_are_assembled_and_selected_by_work() {
    let _work = crate::work::test_work();
    let (producer_dir, follower_dir) = (Temp::new(), Temp::new());
    let table = ParameterTable::private_tiny();
    let mut producer = node(&producer_dir, &table);
    let mut follower = node(&follower_dir, &table);
    let origin = follower.tip().release.block_id;
    assert_eq!(producer.tip().release.block_id, origin);
    // The follower assembles each block from the producer's exact bytes.
    let fetch = |follower: &mut TinyNode, parent: Hash, input: &BlockInput| {
        let header = HeaderEnvelope::decode_framed(&input.header).unwrap();
        let (child, body) = (header.id(), header.fields().body_id);
        let mut read = u64::MAX;
        let assembled = follower
            .assemble_package(
                parent,
                child,
                &mut read,
                u64::MAX,
                u64::MAX,
                |kind, id| -> std::io::Result<&[u8]> {
                    match kind {
                        HashContext::BlockHeader if id == child => Ok(&input.header),
                        HashContext::BlockBody if id == body => Ok(&input.body),
                        HashContext::EditPayload => input
                            .payloads
                            .get(&id)
                            .map(Vec::as_slice)
                            .ok_or_else(|| std::io::ErrorKind::NotFound.into()),
                        _ => panic!("unexpected package owner {kind:?}"),
                    }
                },
            )
            .unwrap();
        assert_eq!(
            (&assembled.header, &assembled.body, &assembled.payloads),
            (&input.header, &input.body, &input.payloads)
        );
        follower.stage(assembled).unwrap()
    };
    let extend = |node: &mut TinyNode, mut tip: Hash, count: usize, producer: u8| {
        let mut inputs = Vec::new();
        for _ in 0..count {
            let input = payment(node, tip, [producer; 32], &[]).unwrap();
            tip = node.stage(input.clone()).unwrap();
            inputs.push(input);
        }
        (tip, inputs)
    };
    let (mut shared, prefix) = extend(&mut producer, origin, 2, 0x51);
    for input in &prefix {
        follower.stage(input.clone()).unwrap();
    }
    producer.follow([]).unwrap();
    follower.follow([]).unwrap();
    for (round, depth) in [1usize, 2, 5].into_iter().enumerate() {
        let fork = shared;
        let height = follower.tip().release.point.height;
        assert_eq!(follower.tip().release.block_id, fork);
        // The follower's own tip T, `depth` blocks above the fork point.
        let (own, _) = extend(&mut follower, fork, depth, 0x70 + round as u8);
        follower.follow([]).unwrap();
        assert_eq!(follower.tip().release.block_id, own);
        let interior = follower.tip().release.point.height - depth as u64;
        assert_eq!(interior, height);
        // A lighter peer branch from the same fork point is checked and
        // stays unselected.
        if depth > 1 {
            let (lighter, inputs) = extend(&mut producer, fork, depth - 1, 0x60 + round as u8);
            let mut parent = fork;
            for input in &inputs {
                parent = fetch(&mut follower, parent, input);
            }
            assert_eq!(parent, lighter);
            assert!(follower.staged(lighter));
            follower.follow([]).unwrap();
            assert_eq!(follower.tip().release.block_id, own);
        }
        // The heavier peer branch forks at the interior block and wins.
        let (heavier, inputs) = extend(&mut producer, fork, depth + 1, 0x50 + round as u8);
        producer.follow([]).unwrap();
        assert_eq!(producer.tip().release.block_id, heavier);
        let mut parent = fork;
        for input in &inputs {
            parent = fetch(&mut follower, parent, input);
        }
        let switch = follower.follow([]).unwrap();
        assert_eq!(switch.common_height, height, "fork {depth} below the tip");
        assert_eq!(switch.detach.len(), depth);
        assert_eq!(switch.attach.len(), depth + 1);
        assert_eq!(follower.tip().release, producer.tip().release);
        assert_eq!(follower.tip().chainwork, producer.tip().chainwork);
        shared = heavier;
    }
    // The checked child of an interior block is no longer assembled: the
    // staging cursor advanced past it.
    let first = follower.nodes[&shared].state.release.point.height;
    let parent = follower.prefix(shared).unwrap().id_at(first - 2).unwrap();
    let child = follower.prefix(shared).unwrap().id_at(first - 1).unwrap();
    assert!(matches!(
        follower.assemble_package::<&[u8]>(parent, child, &mut 0, 0, 0, |_, _| {
            panic!("an advanced staging cursor opened a copy")
        }),
        Err(Failure::StaleCursor)
    ));
}

#[test]
fn metered_inspection_replays_a_complete_journal_at_its_measured_length() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let bundle = genesis(&table);
    let mut writer = node(&dir, &table);
    let origin = writer.tip().release.block_id;
    let first = next(&mut writer, origin, [0x73; 32], &[]);
    let second = next(&mut writer, first, [0x73; 32], &[]);
    writer.follow([]).unwrap();
    let latest = writer.archive.last_record().unwrap();
    drop(writer);

    // Copy the committed files into a clean archive. Windows redo
    // verification has its own budget test and reads additional copies.
    let clean = Temp::new();
    let scratch = Temp::new();
    let copy = |name: &str| {
        let path = clean.0.join(name);
        let raw = std::fs::read(dir.0.join(name)).unwrap();
        archive::write_inspection_fixture(&path, &raw);
        std::fs::metadata(path).unwrap().len()
    };
    archive::private_dir(&clean.0.join("chain")).unwrap();
    archive::private_dir(&clean.0.join("exam")).unwrap();
    let identity = copy("chain/00000000000000000000.nbe");
    let journal: u64 = (1..=latest)
        .map(|i| copy(&format!("chain/{i:020}.nbe")))
        .sum();
    let catalog = copy("exam/length.v1") + copy("exam/objects.v1");
    // A sealed journal is complete only with its commit inventory,
    // and inspection charges both inventory files like the journal.
    let inventory = copy("chain/commit-index") + copy("chain/committed-end");
    let record_reads = if cfg!(windows) { journal } else { 2 * journal };
    let demand = 2 * identity + catalog + record_reads + inventory;
    for offset in [-1, 0, 1] {
        let mut reads = crate::node::InspectionReadBudget::with_bytes(
            demand.checked_add_signed(offset).unwrap(),
        );
        let splits =
            Archive::selected_rejections_with_reads(&clean.0, origin, &mut Some(&mut reads))
                .unwrap();
        let inspected = Coordinator::fixture_with_access(
            &clean.0,
            &bundle.genesis,
            &table,
            CatalogFixture,
            splits,
            ArchiveAccess::Inspect {
                scratch: &scratch.0,
                reads: &mut reads,
            },
        );
        if offset < 0 {
            assert!(
                matches!(
                    inspected,
                    Err(Failure::StagingCapacity(archive::INSPECTION_READ_CAPACITY))
                ),
                "{:?}, remaining {}",
                inspected.as_ref().err(),
                reads.remaining()
            );
        } else {
            let inspected = inspected
                .unwrap_or_else(|error| panic!("{error:?}, remaining {}", reads.remaining()));
            assert!(!inspected.inspection_incomplete());
            assert_eq!(inspected.tip().release.block_id, second);
            assert_eq!(reads.remaining(), offset as u128);
            let extent = inspected.inspection_extent().unwrap();
            assert_eq!(extent.decoded_records, latest + 1);
            assert_eq!(extent.decoded_bytes, identity + journal);
        }
    }
}

#[test]
fn keyless_payment_pins_at_twenty_four_and_recovers() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let mut node = node(&dir, &table);
    let payout = [0x73; 32];
    let origin = node.tip().release.block_id;
    let first = payment(&node, origin, payout, &[]).unwrap();
    assert_eq!(first.header.len(), 591);
    assert_eq!(first.body, [6, 0, 0, 0, 0, 0, 0]);
    let mut bad_copy = first.clone();
    bad_copy.body[2] ^= 1;
    assert!(matches!(node.stage(bad_copy), Err(Failure::Pending)));
    let mut wrong = first.clone();
    let mut changed = BlockHeader::decode_exact(&wrong.header).unwrap();
    changed.part_root = [0x68; 32];
    wrong.header = mine(changed);
    assert!(matches!(
        node.stage(wrong),
        Err(Failure::Invalid("package parts root"))
    ));
    let first = node.stage(first).unwrap();
    let mut id = first;
    for _ in 2..=24 {
        id = next(&mut node, id, payout, &[]);
    }
    node.follow([]).unwrap();
    assert_eq!(node.checkpoint(), (0, origin));
    let at_24 = id;
    id = next(&mut node, id, payout, &[]);
    node.follow([]).unwrap();
    assert_eq!(node.tip().release.block_id, id);
    assert_eq!(node.checkpoint(), (1, first));
    let sibling = next(&mut node, at_24, [0x75; 32], &[]);
    let replacement = next(&mut node, sibling, payout, &[]);
    assert_eq!(node.follow([]).unwrap().common_height, 24);
    assert_eq!(node.tip().release.block_id, replacement);
    assert!(
        node.tip()
            .ledger
            .ledger()
            .account(payout)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        node.tip().ledger.state().supply,
        26 * nacre_rewards::BLOCK_PAY
    );

    let scratch = Temp::new();
    let bundle = genesis(&table);
    let upgrades = dir.0.join("upgrades");
    std::fs::remove_dir(&upgrades).unwrap();
    let before = std::fs::read_dir(dir.0.join("chain")).unwrap().count();
    let reader = Coordinator::fixture_with_access(
        &dir.0,
        &bundle.genesis,
        &table,
        CatalogFixture,
        vec![],
        ArchiveAccess::Inspect {
            scratch: &scratch.0,
            reads: &mut crate::node::InspectionReadBudget::from_volume(&dir.0).unwrap(),
        },
    )
    .unwrap();
    assert_eq!(reader.tip().release.block_id, replacement);
    assert!(!upgrades.exists());
    let budget = reader.budget_status(Some(origin)).unwrap();
    assert_eq!(budget.at.point.height, 0);
    assert_eq!(budget.pinned, 2);
    assert_eq!(budget.next_update, Some(168));
    assert_eq!(
        std::fs::read_dir(dir.0.join("chain")).unwrap().count(),
        before
    );

    drop(node);
    let recovered = super::tiny_genesis::node(&dir, &table);
    assert_eq!(recovered.tip().release.block_id, replacement);
    assert_eq!(recovered.tip().capacity.exponents(), Exponents::default());
}

pub(super) fn mining_key() -> HybridSecretKey {
    HybridSecretKey::from_seeds(&[3; 32], &[4; 32]).unwrap()
}

// Twice the sum of block pay and the first improvement subsidy, with zero tips.
pub(super) const FIRST_SCORE_BOND: u128 = 50_771_604;

pub(super) fn mining_grant_action(principal: u128) -> Vec<u8> {
    let mut action = vec![42];
    action.extend(mining_key().public_key().unwrap().to_nbe());
    principal.encode(&mut action);
    action
}

fn account(secret: &HybridSecretKey) -> (Hash, AuthRule) {
    let rule = AuthRule::Single(Box::new(secret.public_key().unwrap()));
    (h(HashContext::Account, &rule.encode_to_vec()), rule)
}

fn signed_action(
    net: Net,
    expiry: u64,
    nonce: u64,
    limit: u64,
    action: &[u8],
    secret: &HybridSecretKey,
    initial: bool,
) -> Vec<u8> {
    let (sender, rule) = account(secret);
    let mut core = vec![1, 0];
    net.network_id().encode(&mut core);
    net.fork_id().encode(&mut core);
    sender.encode(&mut core);
    0u16.encode(&mut core);
    nonce.encode(&mut core);
    core.push(0); // Master.
    initial.then_some(rule).encode(&mut core);
    1u128.encode(&mut core);
    0u128.encode(&mut core);
    limit.encode(&mut core);
    expiry.encode(&mut core);
    core.extend([0, 1]); // No payer, one action.
    core.extend(action);
    core.push(0); // No memo.
    let context = SigningContext::from_core(
        net,
        SigningPurpose::Tx,
        SigningPurpose::Tx.signer_role(),
        &core,
    )
    .unwrap();
    let mut wire = vec![1, 0];
    wire.extend(&core);
    Proof::new(vec![secret.sign(context.message()).unwrap()])
        .unwrap()
        .encode(&mut wire);
    wire.push(0);
    wire
}

#[test]
fn matured_keyless_pay_funds_setup_and_close_with_rollback_risk() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let mut node = node(&dir, &table);
    let master = key();
    let (payout, _) = account(&master);
    let net = Net::new(genesis(&table).genesis.network.id(), 0).unwrap();
    let mut parent = node.tip().release.block_id;
    for _ in 1..=144 {
        parent = next(&mut node, parent, payout, &[]);
    }
    let balance = node.nodes[&parent]
        .state
        .ledger
        .ledger()
        .account(payout)
        .unwrap()
        .unwrap();
    assert_eq!(balance.balance, 44 * nacre_rewards::BLOCK_PAY);
    assert!(balance.auth.is_none());
    let principal = 1_000_000u128;
    let action = mining_grant_action(principal);

    let failed = signed_action(net, 145, 0, 400_000, &action, &master, true);
    assert_eq!(failed.len(), 7471);
    let failed = next(&mut node, parent, payout, &[failed]);
    let failed_state = &node.nodes[&failed].state;
    assert_eq!(failed_state.receipts[0].outcome, Outcome::Exhausted(0));
    assert_eq!(failed_state.receipts[0].fee_burned, 1);
    let account = failed_state
        .ledger
        .ledger()
        .account(payout)
        .unwrap()
        .unwrap();
    assert!(account.auth.is_some());
    assert_eq!(account.lanes[0], 1);
    assert!(
        failed_state
            .ledger
            .ledger()
            .mining_grant(payout)
            .unwrap()
            .is_none()
    );

    let setup = signed_action(net, 146, 1, 400_000, &action, &master, false);
    assert_eq!(setup.len(), 5485);
    let opened = next(&mut node, failed, payout, &[setup]);
    let granted = &node.nodes[&opened].state;
    assert_eq!(granted.receipts[0].units, 372_320);
    let grant = granted
        .ledger
        .ledger()
        .mining_grant(payout)
        .unwrap()
        .unwrap();
    assert_eq!(
        (grant.free, grant.locked, grant.deposit),
        (principal, 0, 2_172)
    );
    let mut close = vec![43];
    grant.id.encode(&mut close);
    let action = signed_action(net, 147, 2, 400_000, &close, &master, false);
    let closed = next(&mut node, opened, payout, &[action]);
    node.follow([]).unwrap();
    assert_eq!(node.tip().release.block_id, closed);
    let status = node
        .mining_status(payout, Some(&stopped(payout, grant.id)), None)
        .unwrap();
    assert_eq!(status.grant.current, None);
    assert_eq!(status.exposure[0].returned, principal);
    assert_eq!(status.exposure[0].rollback_risk, principal);
    let mut descendant = closed;
    for _ in 148..=171 {
        descendant = next(&mut node, descendant, payout, &[]);
    }
    node.follow([]).unwrap();
    let status = node
        .mining_status(payout, Some(&stopped(payout, grant.id)), None)
        .unwrap();
    assert!(status.exposure[0].pinned);
    assert_eq!(status.exposure[0].rollback_risk, 0);
    let historical = node
        .mining_status(payout, Some(&stopped(payout, grant.id)), Some(opened))
        .unwrap();
    assert_eq!(historical.grant.current, Some(grant.id));
    assert_eq!(historical.exposure[0].closed, None);
    assert_eq!(historical.exposure[0].rollback_risk, 0);
}

#[test]
fn c04_grant_pages_match_full_history_across_replacement_and_recovery() {
    use crate::node::grant_history::test_counts::MATERIALIZED;
    use nacre_rules::grants::{GrantExposurePoint, grant_exposure};

    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let master = key();
    let payout = account(&master).0;
    let net = Net::new(genesis(&table).genesis.network.id(), 0).unwrap();
    let mut node = node(&dir, &table);
    let mut parent = node.tip().release.block_id;
    for _ in 1..=488 {
        parent = next(&mut node, parent, payout, &[]);
    }
    let limit = 2_000_000u128;
    let mut create = vec![42];
    create.extend(mining_key().public_key().unwrap().to_nbe());
    limit.encode(&mut create);
    let open = |height, nonce| {
        let wire = signed_action(net, height, nonce, 500_000, &create, &master, nonce == 0);
        let policy = SettlementParameters::from_checked_table(&table.encode_to_vec())
            .unwrap()
            .authority_policy();
        let tx = SignedTx::read(&mut Reader::new(&wire), policy).unwrap();
        let id = h(HashContext::Tx, tx.core);
        (wire, id)
    };
    let close = |height, nonce, id: Hash| {
        let mut action = vec![43];
        id.encode(&mut action);
        signed_action(net, height, nonce, 500_000, &action, &master, false)
    };
    let mut grants = Vec::new();
    for height in 489..507 {
        let nonce = 2 * (height - 489);
        let (wire, id) = open(height, nonce);
        parent = next(
            &mut node,
            parent,
            payout,
            &[wire, close(height, nonce + 1, id)],
        );
        grants.push((id, height, Some(height)));
    }
    let (a_wire, a) = open(507, 36);
    parent = next(&mut node, parent, payout, &[a_wire]);
    let h508 = next(&mut node, parent, payout, &[]);
    let (b_wire, b) = open(509, 38);
    let h509 = next(
        &mut node,
        h508,
        payout,
        &[close(509, 37, a), b_wire, close(509, 39, b)],
    );
    let (c_wire, c) = open(510, 40);
    let h510 = next(&mut node, h509, payout, &[c_wire]);
    node.follow([]).unwrap();
    grants.extend([(a, 507, Some(509)), (b, 509, Some(509)), (c, 510, None)]);

    let expected = |at, pin| {
        grants
            .iter()
            .filter(|&&(_, opened, _)| opened <= at)
            .map(|&(id, opened, closed)| {
                let points = (opened..=at).map(|height| GrantExposurePoint {
                    height,
                    remaining: closed.is_none_or(|close| height < close).then_some(limit),
                    collected: 0,
                    returned: (closed == Some(height)).then_some(limit),
                });
                grant_exposure(id, limit, opened, at, pin, points).unwrap()
            })
            .collect::<Vec<_>>()
    };

    MATERIALIZED.set(0);
    let first = node.mining_exposure(payout, None, None, None).unwrap();
    assert_eq!(MATERIALIZED.get(), 20);
    assert_eq!(first.at.block_id, h510);
    let cursor = first.next_cursor.unwrap();
    let second = node
        .mining_exposure(payout, Some(h510), None, Some(cursor))
        .unwrap();
    assert_eq!(MATERIALIZED.get(), 21);
    assert_eq!(second.items.len(), 1);
    assert!(second.next_cursor.is_none());
    assert_eq!(
        [first.items, second.items].concat(),
        expected(510, first.pinned)
    );
    assert!(matches!(
        node.mining_exposure(payout, Some(h509), None, Some(cursor)),
        Err(Failure::StaleCursor)
    ));
    assert!(matches!(
        node.mining_exposure([0xaa; 32], None, None, Some(cursor)),
        Err(Failure::StaleCursor)
    ));
    for limit in [0, 101] {
        assert!(
            node.mining_exposure(payout, None, Some(limit), None)
                .is_err()
        );
    }
    let third = node.mining_exposure(payout, None, Some(100), None).unwrap();
    assert_eq!(third.items, expected(510, third.pinned));

    MATERIALIZED.set(0);
    let status = node.mining_status(payout, None, None).unwrap();
    assert_eq!(MATERIALIZED.get(), 21); // 20 page rows and one last_closed.
    assert_eq!(status.grant.current, Some(c));
    assert_eq!(status.grant.last_closed.unwrap().id, b);
    assert_eq!(status.grant.remaining_risk, limit);
    assert!(!status.exposure.iter().any(|row| row.id == c));
    // Latest closed can also fall beyond the page while no grant is current.
    let h511 = next(&mut node, h510, payout, &[close(511, 41, c)]);
    node.follow([]).unwrap();
    let closed = node.mining_status(payout, None, None).unwrap();
    assert_eq!(closed.grant.last_closed.unwrap().id, c);
    assert_eq!(closed.grant.remaining_risk, 0);
    assert_eq!(closed.grant.last_closed.unwrap().rollback_risk, limit);
    assert_eq!(
        node.mining_exposure(payout, None, None, Some(cursor))
            .unwrap()
            .at
            .block_id,
        h510
    );
    assert_eq!(node.tip().release.block_id, h511);

    let historical = node
        .mining_exposure(payout, Some(h508), Some(100), None)
        .unwrap();
    assert_eq!(historical.items, expected(508, historical.pinned));
    let common_cursor = node
        .mining_exposure(payout, Some(h508), Some(1), None)
        .unwrap()
        .next_cursor
        .unwrap();

    let h509_other = next(&mut node, h508, [0x73; 32], &[]);
    let mut winner = h509_other;
    for _ in 510..=512 {
        winner = next(&mut node, winner, payout, &[]);
    }
    assert_eq!(node.follow([]).unwrap().common_height, 508);
    assert!(matches!(
        node.mining_exposure(payout, None, None, Some(cursor)),
        Err(Failure::StaleCursor)
    ));
    assert!(matches!(
        node.mining_exposure(payout, Some(h508), None, Some(common_cursor)),
        Err(Failure::StaleCursor)
    ));
    let status = node.mining_status(payout, None, None).unwrap();
    assert_eq!(status.at.block_id, winner);
    assert_eq!(status.grant.current, Some(a));
    assert_eq!(status.exposure.len(), 19);
    assert_eq!(status.exposure[18].closed, None);
    assert_eq!(status.grant.last_closed.unwrap().id, grants[17].0);
    assert!(status.next_cursor.is_none());
    drop(node);

    let recovered = super::tiny_genesis::node(&dir, &table);
    let page = recovered.mining_exposure(payout, None, None, None).unwrap();
    assert_eq!(page.at, status.at);
    assert_eq!(page.items, status.exposure);
    assert_eq!(
        recovered.mining_status(payout, None, None).unwrap().grant,
        status.grant
    );
}

fn training_auth(
    net: Net,
    purpose: SigningPurpose,
    core: &[u8],
    secret: &HybridSecretKey,
    initial: bool,
) -> AuthorityContent {
    let (_, rule) = account(secret);
    let ctx = SigningContext::from_core(net, purpose, purpose.signer_role(), core).unwrap();
    AuthorityContent {
        signer: nacre_ledger::Signer::Master,
        initial: initial.then_some(rule),
        proof: Proof::new(vec![secret.sign(ctx.message()).unwrap()]).unwrap(),
    }
}

pub(super) fn model_edit(
    manifest: &Manifest,
    channel: u32,
    word: f32,
    rebase: bool,
) -> nacre_edit::EditPayload {
    use nacre_edit::{EditPayload, Kind, Op, Origin, Recipe, Region, Span};
    let operations = ["embed_tokens.weight", "norm.weight", "lm_head.weight"]
        .into_iter()
        .map(|name| {
            let (id, tensor) = manifest
                .tensors()
                .iter()
                .enumerate()
                .find(|(_, tensor)| tensor.name() == name)
                .unwrap();
            Op::Replace {
                dst: Region {
                    tensor_id: id as u64,
                    slot: None,
                    axes: vec![
                        Span {
                            lo: channel,
                            hi: channel + 1
                        };
                        tensor.shape().len()
                    ],
                },
                values: vec![word.to_bits()],
            }
        })
        .collect();
    EditPayload {
        kind: Kind::Replace,
        rebase,
        operations,
        recipe: Recipe {
            method: "test".into(),
            probes: Vec::new(),
            data: Vec::new(),
            optimizer: "none".into(),
            settings: Vec::new(),
            seed: [0; 32],
            contributor: Origin::Script {
                builder_id: "r".into(),
            },
        },
    }
}

fn register(
    node: &mut TinyNode,
    parent: Hash,
    secret: &HybridSecretKey,
    edit: &nacre_edit::EditPayload,
    expected: Option<Hash>,
) -> (Hash, TrainingCase) {
    register_for(node, parent, secret, edit, expected, None)
}

pub(super) struct SignedTrainingCase {
    pub signed: Vec<u8>,
    pub opening: RevealCore,
    pub raw: Vec<u8>,
    authority: AuthorityContent,
}

impl SignedTrainingCase {
    pub(super) fn reveal_proof(
        &self,
        draw: Hash,
        secret: &HybridSecretKey,
    ) -> (RevealCore, AuthorityContent) {
        let opening = RevealCore {
            draw,
            ..self.opening
        };
        let (network, fork) = opening.context.net;
        let auth = training_auth(
            Net::new(network, fork).unwrap(),
            SigningPurpose::RevealSign,
            &opening.wire(),
            secret,
            self.authority.initial.is_some(),
        );
        (opening, auth)
    }
}

pub(super) fn signed_training<S: CatalogSource>(
    node: &Coordinator<S, Fixture>,
    parent: Hash,
    secret: &HybridSecretKey,
    edit: &nacre_edit::EditPayload,
    expected: Option<Hash>,
    bounty: Option<Hash>,
) -> SignedTrainingCase {
    let order = node.prefix(parent).unwrap();
    let (_, start) = order.opening().unwrap();
    let net = Net::new(start.context.net.0, start.context.net.1).unwrap();
    let author = account(secret).0;
    let salt = [start.context.start as u8; 32];
    let prior = &node.nodes[&parent].state;
    let rules = &prior.rules;
    let limits = Window::opening_limits(rules, start, prior).unwrap();
    let raw = edit.encode(&limits).unwrap();
    let payload = h(HashContext::EditPayload, &raw);
    let declared = edit.declaration(order.height(), &limits).unwrap();
    let declaration = declared.encode(&limits).unwrap();
    let mut commit = CommitmentCore {
        context: start.context,
        rules: order.active().rules,
        pool: order.active().pool,
        author,
        payer: author,
        hidden: h(
            HashContext::CommitHide,
            &hiding_preimage(start.context, author, salt, payload),
        ),
        bounty,
        expected,
        declaration: &declaration,
        fee: 0,
        stamp: 0,
    };
    let (fee, bits) = rules
        .registrations
        .terms(
            start.context,
            declared.uses.len() as u128,
            !declared.changes.is_empty(),
        )
        .unwrap();
    commit.fee = fee;
    let mut signed = loop {
        let wire = commit.wire();
        if nacre_rules::admission::stamp_passes(&wire, bits) {
            break wire;
        }
        commit.stamp += 1;
    };
    let initial = prior
        .ledger
        .ledger()
        .account(author)
        .unwrap()
        .and_then(|account| account.auth)
        .is_none();
    let authority = training_auth(net, SigningPurpose::CommitSign, &signed, secret, initial);
    signed.extend(
        authority
            .to_nbe(rules.terms.authority_policy().caps)
            .unwrap(),
    );
    signed.push(0);
    let opening = RevealCore {
        context: start.context,
        commit: h(HashContext::Commit, &signed),
        author,
        draw: [0; 32],
        salt,
        payload,
        length: raw.len() as u64,
        signals: 0,
    };
    SignedTrainingCase {
        signed,
        opening,
        raw,
        authority,
    }
}

pub(super) fn register_for<S: CatalogSource + Clone>(
    node: &mut Coordinator<S, Fixture>,
    parent: Hash,
    secret: &HybridSecretKey,
    edit: &nacre_edit::EditPayload,
    expected: Option<Hash>,
    bounty: Option<Hash>,
) -> (Hash, TrainingCase) {
    let SignedTrainingCase {
        signed,
        opening,
        raw,
        authority,
    } = signed_training(node, parent, secret, edit, expected, bounty);
    let order = node.prefix(parent).unwrap();
    let (trial, start) = order.opening().unwrap();
    let starts = BTreeMap::from([(start.heights.start, start)]);
    let net = Net::new(start.context.net.0, start.context.net.1).unwrap();
    let rules = node.nodes[&parent].state.rules.clone();
    let mut reader = Reader::new(&signed);
    let record = body::Registration::read(&mut reader, &rules, &starts).unwrap();
    assert_eq!(reader.remaining(), 0);
    let mut input = payment(node, parent, [0x81; 32], &[]).unwrap();
    let mut header = BlockHeader::decode_exact(&input.header).unwrap();
    if record.parsed.fee > 0 {
        use nacre_rules::admission::EnrollmentContext;
        let prior = &node.nodes[&parent].state;
        let attempt = attempt(net, trial);
        let mut journal = prior
            .ledger
            .begin_staggered_height(
                &rules.terms,
                BlockContext {
                    net,
                    genesis: order.genesis_id(),
                    parent,
                    pool: order.active().pool,
                    kind: BlockKind::Ordinary(attempt),
                },
                Some(attempt),
            )
            .unwrap();
        let checked = nacre_ledger::verify_commitment(
            journal.effective_parent(),
            attempt,
            record.core,
            &authority,
            None,
            rules.terms.authority_policy(),
        )
        .unwrap();
        let (_, enrolled) = journal
            .enroll_training(
                rules.registrations,
                EnrollmentContext {
                    height: header.height,
                    last_transition: order.last_transition(),
                    starts: &starts,
                },
                &[record.candidate()],
                &prior.live_registrations,
                |_, _| Ok(Some(checked.clone())),
            )
            .unwrap();
        assert_eq!(
            enrolled.keys().copied().collect::<Vec<_>>(),
            [opening.commit],
        );
        header.state = journal
            .preview_state(HeightClose {
                accepted: &[],
                gain: 0,
                model: header.model,
                minimum: prior.ledger.state().minimum,
                upgrade: prior.ledger.state().upgrade,
                producer: header.producer,
            })
            .unwrap()
            .hash();
    }
    input.body[2] = 1;
    input.body.splice(3..3, signed.iter().copied());
    header.body_id = h(HashContext::BlockBody, &input.body);
    header.package_bytes = input.body.len() as u64;
    header.part_root = merkle_root(&[&input.body]);
    input.header =
        crate::work::mine_for_test(header, &order.next_work_key().unwrap()).encode_to_vec();
    let id = node.stage(input).unwrap();
    let state = &node.nodes[&id].state;
    assert_eq!(state.registered.len(), 1);
    assert_eq!(state.registered[0].id, opening.commit);
    let window = &state.windows[&start.context.start];
    let signed = nacre_ledger::verify_commitment(
        &window.snapshot,
        window.attempt,
        record.core,
        &authority,
        None,
        rules.terms.authority_policy(),
    )
    .unwrap();
    (
        id,
        TrainingCase {
            opening,
            raw,
            signed,
            initial: authority.initial.is_some(),
        },
    )
}

pub(super) struct TrainingCase {
    opening: RevealCore,
    raw: Vec<u8>,
    signed: nacre_ledger::VerifiedCommitment,
    initial: bool,
}

impl TrainingCase {
    pub(super) fn set_signals(&mut self, signals: u32) {
        self.opening.signals = signals;
    }
}

fn produce_model<S: CatalogSource + Clone>(
    node: &Coordinator<S, Fixture>,
    anchor: Release,
    parent: Release,
    opening: RevealCore,
    rules_id: Hash,
    raw: &[u8],
) -> Manifest {
    let store = &node.env.store;
    let limits = node.env.rules.limits;
    let start = opening.context.start;
    let b = start + node.env.rules.order.get("TrialBlocks") - 1;
    let trial = nacre_edit::TrialContext {
        anchor,
        rules: rules_id,
        start,
        trial: opening.context.trial,
        first_inclusion: b,
        last_inclusion: b,
    };
    let a = store.pin(&anchor, |_| Ok(())).unwrap();
    let p = store.pin(&parent, |_| Ok(())).unwrap();
    let edit = nacre_edit::EditPayload::decode(raw, &limits).unwrap();
    let declaration = edit
        .declaration(anchor.point.height, &limits)
        .unwrap()
        .check(&a, trial, &limits)
        .unwrap();
    let mut locks = nacre_edit::AdmissionLocks::new(trial, limits).unwrap();
    let admitted = locks.admit(declaration).unwrap().unwrap();
    let minimum = p.manifest().stats().parameters;
    let prefix = if parent.point.height < b - 1 {
        nacre_edit::Prefix::new(&a, trial, b, limits, minimum)
    } else {
        nacre_edit::Prefix::from_live_parent(&a, &p, trial, limits, minimum, false, Vec::new())
    }
    .unwrap();
    let candidate = prefix.apply(&admitted, &edit).unwrap();
    for (&id, bytes) in candidate.fields() {
        assert_eq!(store.put_field(bytes).unwrap(), id);
    }
    store.put_manifest(candidate.manifest()).unwrap();
    candidate.manifest().clone()
}

pub(super) fn score_block<S: CatalogSource + Clone>(
    node: &Coordinator<S, Fixture>,
    parent: Hash,
    trained: &TrainingCase,
    secret: &HybridSecretKey,
    payout: Hash,
    grant: Option<Hash>,
    corrupt_first: bool,
) -> BlockInput {
    score_block_with_posting(
        node,
        parent,
        trained,
        secret,
        payout,
        grant,
        corrupt_first,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn score_block_with_posting<S: CatalogSource + Clone>(
    node: &Coordinator<S, Fixture>,
    parent: Hash,
    trained: &TrainingCase,
    secret: &HybridSecretKey,
    payout: Hash,
    grant: Option<Hash>,
    corrupt_first: bool,
    posting: Option<&[u8]>,
) -> BlockInput {
    let order = node.prefix(parent).unwrap();
    let prior = &node.nodes[&parent].state;
    let (trial, _) = order.landing().unwrap().unwrap();
    let net = Net::new(order.network(), order.active().fork).unwrap();
    let view = prior.trial_exams[&trial.heights.a]
        .view(exam_trial(trial))
        .unwrap();
    let input = order.draw_input().unwrap();
    let rules = &prior.rules;
    let (delay, seed) = crate::DelayProof::generate(&input, &rules.order).unwrap();
    let draw = view.draw(seed.hash()).unwrap();
    let a = node.nodes[&trial.anchor].state.release;
    let before = node
        .env
        .store
        .read_manifest(prior.release.point.model)
        .unwrap();
    let after = produce_model(
        node,
        a,
        prior.release,
        trained.opening,
        order.active().rules,
        &trained.raw,
    );
    let ends = [
        super::super::scoring::Endpoint::load(&node.env.store, &before).unwrap(),
        super::super::scoring::Endpoint::load(&node.env.store, &after).unwrap(),
    ];
    let mut rows = Vec::new();
    let mut roots = Vec::new();
    for (pos, row) in draw.items().iter().enumerate() {
        let job = super::super::scoring::Job::load(&draw, view, pos, &mut CatalogFixture).unwrap();
        let kind = row.row.kind;
        let (baseline, left) = job.run_with_history(&ends[0], kind, None).unwrap();
        let (mut child, right) = job.run_with_history(&ends[1], kind, None).unwrap();
        if corrupt_first && pos == 0 {
            child.value += 1;
        }
        let item = super::super::body::Item {
            comparison: 1,
            position: pos as u16,
            kind,
            ordinal: row.ordinal,
            baseline,
            child,
            histories: (kind >= 17).then(|| {
                [
                    nacre_codec::List::new(left).unwrap(),
                    nacre_codec::List::new(right).unwrap(),
                ]
            }),
        };
        roots.push(item.digest(draw.hash(), &before, &after));
        rows.push(item);
    }
    let (quality, ..) = super::super::items::statistics(&rows, &rules.order).unwrap();
    let gain = u64::try_from(quality).unwrap();
    assert!(gain >= order.demand().unwrap());
    let mut opening = trained.opening;
    opening.draw = draw.hash();
    let reveal = opening.wire();
    let auth = training_auth(
        net,
        SigningPurpose::RevealSign,
        &reveal,
        secret,
        trained.initial,
    );
    let mut body = vec![6, 0, 0, u8::from(posting.is_some())];
    if let Some(tx) = posting {
        body.extend_from_slice(tx);
    }
    body.extend([0, 1]);
    trial.anchor.encode(&mut body);
    trial.heights.a.encode(&mut body);
    trial.heights.j.encode(&mut body);
    trial.heights.s.encode(&mut body);
    input.block_id.encode(&mut body);
    seed.hash().encode(&mut body);
    view.view().hash().encode(&mut body);
    draw.hash().encode(&mut body);
    delay.encode(&mut body);
    merkle_root(&[opening.commit]).encode(&mut body);
    body.push(1);
    body.extend(&reveal);
    body.extend(auth.to_nbe(rules.terms.authority_policy().caps).unwrap());
    (quality as i64).encode(&mut body);
    0u64.encode(&mut body);
    gain.encode(&mut body);
    after.model_hash().encode(&mut body);
    VarU64(rows.len() as u64).encode(&mut body);
    for row in &rows {
        row.encode(&mut body);
    }

    let start = &prior.windows[&trial.heights.a];
    let mut journal = prior
        .ledger
        .begin_staggered_height_with_upgrades(
            &rules.terms,
            BlockContext {
                net,
                genesis: order.genesis_id(),
                parent,
                pool: order.active().pool,
                kind: BlockKind::Improvement {
                    attempt: start.attempt,
                    start_root: start.snapshot.root(),
                },
            },
            Some(attempt(net, order.opening().unwrap().0)),
            None,
            prior.upgrades.retiring(),
        )
        .unwrap();
    journal
        .verify_enrolled_opening(&trained.signed, &reveal, &auth)
        .unwrap();
    let mut upgrades = prior.upgrades.clone();
    upgrades.starts(journal.height());
    if let Some(tx) = posting {
        let tx = SignedTx::read(&mut Reader::new(tx), rules.terms.authority_policy()).unwrap();
        journal
            .include_transaction(&tx.request(net, prior.ledger.state().base_rate))
            .unwrap();
        let mut source = node.source.clone();
        let mut catalogs = upgrade::Catalogs::new(&rules.order);
        for proposal in journal.included_proposals() {
            node.env.prepare_catalog(
                proposal,
                &mut source,
                &mut catalogs,
                &upgrades,
                prior.exams.active(),
                prior.catalog_stage,
            );
        }
        let mut attempted = upgrade::Attempted::new(&rules.order);
        journal
            .execute_actions_with_proposals(|proposal, ledger| {
                match node.env.stage_and_post(
                    &order,
                    prior,
                    ledger,
                    proposal,
                    &mut source,
                    &mut attempted,
                    &catalogs,
                    &mut upgrades,
                ) {
                    Ok(()) => Ok(true),
                    Err(error) => upgrade::classify_posting(error),
                }
            })
            .unwrap();
        assert_eq!(journal.receipts()[0].outcome, Outcome::Success);
    }
    let bounty = trained.signed.bounty();
    if let Some(id) = bounty {
        journal
            .post_bounty_tag(
                id,
                nacre_ledger::BountyTag {
                    height: journal.height(),
                    position: 0,
                    commit: opening.commit,
                    author: opening.author,
                    before: before.model_hash(),
                    after: after.model_hash(),
                    rules: order.active().rules,
                },
                0,
            )
            .unwrap();
    }
    let awards = [nacre_ledger::AcceptedAward {
        commit: opening.commit,
        author: opening.author,
        gain,
        bounty,
    }];
    let closing = upgrades
        .finish(
            journal.height(),
            [(opening.signals, gain)],
            journal.ledger(),
        )
        .unwrap();
    journal.defer_proposal_closing(closing);
    let close = HeightClose {
        accepted: &awards,
        gain,
        model: after.model_hash(),
        minimum: prior.ledger.state().minimum,
        upgrade: upgrades.commitment(order.active().rules).unwrap(),
        producer: payout,
    };
    let mut header =
        BlockHeader::decode_exact(&payment(node, parent, payout, &[]).unwrap().header).unwrap();
    header.state = journal
        .preview_state_with_mining(close, grant)
        .unwrap()
        .hash();
    header.gain = gain;
    let tx_roots = journal.transaction_roots();
    header.tx_count = tx_roots.count;
    header.tx_root = tx_roots.transactions;
    header.witness_root = tx_roots.witnesses;
    header.receipt_root = tx_roots.receipts;
    header.improvements += 1;
    header.last_target = order.demand().unwrap();
    header.model = after.model_hash();
    header.item_count = rows.len() as u64;
    header.item_root = merkle_root(&roots);
    header.body_id = h(HashContext::BlockBody, &body);
    header.package_bytes = (body.len() + trained.raw.len()) as u64;
    header.part_root = merkle_root(&[&[body.as_slice(), trained.raw.as_slice()].concat()]);
    if let Some(grant_id) = grant {
        header.bond = journal.score_bond(payout).unwrap();
        attest_score(&mut header, grant_id);
        assert_eq!(header.encoded_len(), 3997);
    } else {
        assert_eq!(header.encoded_len(), 591);
    }
    BlockInput {
        header: crate::work::mine_for_test(header, &order.next_work_key().unwrap()).encode_to_vec(),
        body,
        payloads: BTreeMap::from([(opening.payload, trained.raw.clone())]),
    }
}

pub(super) fn attest_score(header: &mut BlockHeader, grant: Hash) {
    let net = Net::new(header.network, header.fork).unwrap();
    let mut core = header.encode_to_vec();
    core.truncate(crate::HEADER_PREFIX_BYTES);
    core.extend_from_slice(&grant);
    let message =
        nacre_crypto::SigningMessage::from_core(net, SigningPurpose::ScoreAttest, &core).unwrap();
    let mut proof = grant.to_vec();
    proof.extend(mining_key().sign(&message).unwrap().to_nbe().unwrap());
    header.score_auth = Some(crate::ScoreAuthority::new(proof).unwrap());
}

pub(super) fn score_body<'a, S: CatalogSource + Clone>(
    node: &Coordinator<S, Fixture>,
    header: &BlockHeader,
    input: &'a BlockInput,
) -> Body<'a> {
    let order = node.prefix(header.parent).unwrap();
    let snapshot = &node.nodes[&header.parent].state;
    let starts = order
        .registrations()
        .unwrap()
        .into_iter()
        .map(|(trial, terms)| (trial.heights.a, terms))
        .collect();
    Body::read(
        &input.body,
        header,
        &snapshot.rules,
        &starts,
        order.wire_limits(header).unwrap(),
        header.item_count / crate::wire::ROWS_PER_COMPARISON,
    )
    .unwrap()
}

pub(super) fn item_evidence<S: CatalogSource + Clone>(
    node: &Coordinator<S, Fixture>,
    parent: Hash,
    input: &BlockInput,
) -> (BlockHeader, Vec<u8>) {
    let header = BlockHeader::decode_exact(&input.header).unwrap();
    assert_eq!(header.parent, parent);
    let body = score_body(node, &header, input);
    let draw = body.improvement.as_ref().unwrap().draw;
    let model = node.nodes[&parent].state.release.point.model;
    let hashes: Vec<_> = body
        .items
        .iter()
        .map(|item| item.digest_models(draw, model, header.model))
        .collect();
    let mut evidence = vec![2, 0];
    header.id().encode(&mut evidence);
    body.items[0].encode(&mut evidence);
    nacre_codec::ListProof::build(&hashes, 0)
        .unwrap()
        .encode(&mut evidence);
    (header, evidence)
}

#[test]
fn expected_model_lands_next_height_and_is_missing_after_omission() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny()
        .with_values(&[(6, "InitialWork", 1)])
        .unwrap();
    let mut node = node(&dir, &table);
    let payout = [0x81; 32];
    let a = node.tip().release;
    assert!(matches!(
        node.parent_status([0; 32], None),
        Err(Failure::NotFound)
    ));
    let model = node.env.store.read_manifest(a.point.model).unwrap();
    let first_author = key();
    let second_author = HybridSecretKey::from_seeds(&[7; 32], &[8; 32]).unwrap();
    let mut first_edit = model_edit(&model, 0, 1.0, false);
    let (id, _) = model
        .tensors()
        .iter()
        .enumerate()
        .find(|(_, tensor)| tensor.shape().len() == 1 && tensor.name().starts_with("layers.0."))
        .unwrap();
    first_edit.operations.push(nacre_edit::Op::Replace {
        dst: nacre_edit::Region {
            tensor_id: id as u64,
            slot: None,
            axes: vec![nacre_edit::Span { lo: 0, hi: 1 }],
        },
        values: vec![0],
    });
    let (first, u) = register(&mut node, a.block_id, &first_author, &first_edit, None);
    let predicted = produce_model(
        &node,
        a,
        a,
        u.opening,
        node.prefix(first).unwrap().active().rules,
        &u.raw,
    );
    let second_edit = model_edit(&model, 1, 1.0, true);
    let (second, v) = register(
        &mut node,
        first,
        &second_author,
        &second_edit,
        Some(predicted.model_hash()),
    );
    let first_state = node.nodes[&first].state.release;
    let expected_at_18 = Release::new(
        first_state.network.id(),
        first_state.fork,
        [0x99; 32],
        Point {
            height: 18,
            model: predicted.model_hash(),
        },
    )
    .unwrap();
    let predicted_second = produce_model(
        &node,
        first_state,
        expected_at_18,
        v.opening,
        node.prefix(first).unwrap().active().rules,
        &v.raw,
    );
    let third_author = HybridSecretKey::from_seeds(&[12; 32], &[13; 32]).unwrap();
    let third_edit = model_edit(&model, 2, 1.0, true);
    let (mut parent, w) = register(
        &mut node,
        second,
        &third_author,
        &third_edit,
        Some(predicted_second.model_hash()),
    );
    for _ in 4..=17 {
        parent = next(&mut node, parent, payout, &[]);
    }
    node.follow([]).unwrap();
    let independent = node.parent_status(u.opening.commit, None).unwrap();
    let head = node.read(Select::Head).unwrap();
    assert_eq!(
        independent,
        parent_status::with_oracle(&head, u.opening.commit).unwrap()
    );
    assert_eq!(independent.link(), "independent");
    assert_eq!(independent.registration.expected, None);
    assert_eq!(independent.due, None);
    assert_eq!(independent.observed, None);
    let waiting = node.parent_status(v.opening.commit, None).unwrap();
    assert_eq!(
        waiting,
        parent_status::with_oracle(&head, v.opening.commit).unwrap()
    );
    assert_eq!(waiting.link(), "waiting");
    assert!(waiting.occupied());
    assert_eq!(waiting.due, Some(18));
    assert_eq!(waiting.observed, None);
    let first_input = score_block(&node, parent, &u, &first_author, payout, None, false);
    check_scored_replay_errors(&node, parent, &first_input);
    let (header, evidence) = item_evidence(&node, parent, &first_input);
    node.retain_sibling(first_input.clone()).unwrap();
    assert!(!node.dispute([7; 32], &evidence).unwrap());
    assert!(!node.verdict(header.id(), 0).unwrap().upheld);
    let u_id = node.stage(first_input).unwrap();
    let delivered = node.nodes[&u_id].state.delivery;
    assert_eq!(
        (
            delivered.bytes,
            delivered.positions,
            delivered.registrations
        ),
        (12, 3, 1)
    );
    assert_eq!(node.nodes[&u_id].state.budget.positions, 4);
    let v_input = score_block(&node, u_id, &v, &second_author, payout, None, false);
    let mut omitted_input = v_input.clone();
    let mut wrong = BlockHeader::decode_exact(&omitted_input.header).unwrap();
    let idle = next(&mut node, parent, payout, &[]);
    wrong.parent = idle;
    wrong.improvements = 1;
    wrong.last_target = node.prefix(idle).unwrap().demand().unwrap();
    omitted_input.header = mine(wrong);
    let result = node.stage(omitted_input);
    assert!(
        matches!(result, Err(Failure::Invalid("parent-result"))),
        "{result:?}"
    );
    let idle_end = next(&mut node, idle, payout, &[]);
    let idle_wins = next(&mut node, idle_end, payout, &[]);
    let v_id = node.stage(v_input).unwrap();
    node.follow([]).unwrap();
    assert_eq!(node.tip().release.block_id, idle_wins);
    let status = node.parent_status(v.opening.commit, None).unwrap();
    assert_eq!(
        status,
        parent_status::with_oracle(&node.read(Select::Head).unwrap(), v.opening.commit).unwrap()
    );
    assert_eq!(
        (status.attempt, status.link()),
        (TrainingResult::Forfeited, "parent-result")
    );
    assert!(!status.occupied());
    assert_eq!(status.observed, Some(node.nodes[&idle].state.release));
    assert_eq!(status.registration.fee, waiting.registration.fee);
    let idle_due = node.parent_status(v.opening.commit, Some(idle)).unwrap();
    assert_eq!(idle_due.link(), "parent-result");
    assert!(idle_due.occupied());
    assert_eq!(
        node.parent_status(w.opening.commit, Some(idle))
            .unwrap()
            .link(),
        "waiting"
    );
    assert_eq!(
        node.parent_status(w.opening.commit, Some(idle_end))
            .unwrap()
            .link(),
        "parent-result"
    );
    let score_tie = next(&mut node, v_id, payout, &[]);
    let score_wins = next(&mut node, score_tie, payout, &[]);
    node.follow([]).unwrap();
    assert_eq!(node.tip().release.block_id, score_wins);
    let budget = node.budget_status(Some(u_id)).unwrap();
    assert_eq!(
        budget
            .operation_delivery
            .iter()
            .map(|op| {
                (
                    op.comparison,
                    op.operation,
                    op.effective_bytes,
                    op.encoded_bytes,
                )
            })
            .collect::<Vec<_>>(),
        [(1, 1, 4, 4), (1, 2, 4, 4), (1, 3, 4, 4), (1, 4, 0, 4)]
    );
    assert_eq!(
        budget.selected.regular_work,
        budget.endpoint_work.iter().sum()
    );
    assert_eq!(budget.selected.position_work, 4_294_967_296);
    assert_eq!(budget.selected.auxiliary_work, 0);
    let u_entry = &node.nodes[&u_id];
    let panel = u_entry.panel.as_ref().unwrap();
    assert_eq!(budget.selected.total_work(), u_entry.state.score_work);
    assert_eq!(
        u_entry.state.score_work,
        nacre_rules::capacity::work_charge(&panel.endpoint_work, 4).unwrap()
    );
    assert_eq!(
        budget.selected.headroom(),
        budget.selected.live_budget - u_entry.state.score_work
    );
    assert_eq!(u_entry.header().unwrap().id(), header.id());
    assert_eq!(panel.root(), header.item_root);
    let receipts: Vec<_> = u_entry
        .state
        .receipts
        .iter()
        .map(Encode::encode_to_vec)
        .collect();
    assert_eq!(merkle_root(&receipts), header.receipt_root);
    assert_eq!(u_entry.state.ledger.state().hash(), header.state);
    assert_eq!(budget.manifest.model_hash(), header.model);
    assert_eq!(budget.mode, nacre_rules::grants::ScoreMode::FullCheck);
    assert_eq!(budget.endpoint_reservations.len(), 2);
    assert!(
        budget
            .endpoint_work
            .iter()
            .zip(&budget.endpoint_reservations)
            .all(|(actual, reserved)| actual <= reserved)
    );
    let checks = budget.checks.unwrap();
    assert_eq!(checks.local_work, Some(budget.selected.total_work()));
    assert_eq!(checks.reserved_work, budget.selected.total_work());
    let due = node.parent_status(v.opening.commit, Some(u_id)).unwrap();
    assert_eq!(due.at, node.nodes[&u_id].state.release);
    assert_eq!(due.registration.id, v.opening.commit);
    assert_eq!(due.registration.height, 2);
    assert_eq!(due.registration.author, account(&second_author).0);
    assert_eq!(due.registration.payer, account(&second_author).0);
    assert_eq!(due.registration.fee, 0);
    assert_eq!(due.registration.expected, Some(predicted.model_hash()));
    assert_eq!(due.deadline.anchor, first);
    let t = due.deadline.heights;
    assert_eq!((t.a, t.j, t.c, t.s, t.f, t.b), (2, 0, 3, 6, 9, 19));
    assert_eq!(due.due, Some(18));
    assert_eq!(due.observed, Some(due.at));
    assert_eq!(due.link(), "matched");
    assert!(due.occupied());
    let landed = node.parent_status(v.opening.commit, Some(v_id)).unwrap();
    assert_eq!(
        landed,
        parent_status::with_oracle(&node.read_block(Some(v_id)).unwrap(), v.opening.commit)
            .unwrap()
    );
    assert_eq!(landed.link(), "matched");
    assert_eq!(landed.attempt, TrainingResult::Landed);
    assert_eq!(landed.observed, due.observed);
    assert!(!landed.occupied());
    assert_eq!(
        node.parent_status(w.opening.commit, Some(u_id))
            .unwrap()
            .link(),
        "waiting"
    );
    assert_eq!(
        node.parent_status(w.opening.commit, Some(v_id))
            .unwrap()
            .link(),
        "matched"
    );
    let v_budget = node.budget_status(Some(v_id)).unwrap();
    assert_eq!(v_budget.endpoint_work.len(), 2);
    assert_eq!(v_budget.checks.unwrap().checked_pairs, Some(1));

    // A replacement landing on the same model supplies its own observation.
    let u2 = score_block(&node, parent, &u, &first_author, [0x82; 32], None, false);
    let u2_id = node.stage(u2).unwrap();
    let mut same_model = u2_id;
    for _ in 19..=22 {
        same_model = next(&mut node, same_model, payout, &[]);
    }
    node.follow([]).unwrap();
    let substituted = node.parent_status(v.opening.commit, None).unwrap();
    assert_eq!(substituted.at.block_id, same_model);
    assert_eq!(substituted.link(), "matched");
    assert_eq!(substituted.observed, Some(node.nodes[&u2_id].state.release));
    assert_eq!(substituted.registration, due.registration);

    let mut no_registration = a.block_id;
    for _ in 1..=23 {
        no_registration = next(&mut node, no_registration, payout, &[]);
    }
    node.follow([]).unwrap();
    assert_eq!(node.tip().release.block_id, no_registration);
    assert!(matches!(
        node.parent_status(v.opening.commit, None),
        Err(Failure::NotFound)
    ));
    assert!(matches!(
        node.parent_status(v.opening.commit, Some(u2_id)),
        Err(Failure::WrongBranch)
    ));
    let mut matured = score_wins;
    for _ in 22..=42 {
        matured = next(&mut node, matured, payout, &[]);
    }
    node.follow([]).unwrap();
    let matured = node.budget_status(Some(matured)).unwrap();
    assert_eq!(matured.matured_through, 18);
    assert!(budget.selected.points.iter().any(|&points| points > 0));
    assert_eq!(
        matured.window_points.full,
        budget.selected.points.map(u128::from)
    );
    assert_eq!(matured.window_points.backed, [0; 4]);
}

fn check_scored_replay_errors(node: &TinyNode, parent: Hash, input: &BlockInput) {
    let order = node.prefix(parent).unwrap();
    let history = node.service_branch(&order);
    let prior = &node.nodes[&parent].state;
    for (missing, at_median, wrong_gain, expected) in [
        (true, false, false, None),
        (false, true, false, Some("block median time")),
        (true, true, false, None),
        (false, false, true, Some("block gain")),
    ] {
        let mut sample = input.clone();
        let mut header = BlockHeader::decode_exact(&sample.header).unwrap();
        assert_eq!((header.work, header.nonce), (1, 0));
        if missing {
            sample.payloads.clear();
        }
        if at_median {
            header.time_ms = order.median_at(order.height()).unwrap();
        }
        if wrong_gain {
            header.gain += 1;
        }
        sample.header = header.encode_to_vec();
        let preview = node
            .env
            .check_scored_template(&history, prior, &sample, &mut CatalogFixture);
        let replay = node.env.replay(
            &history,
            prior,
            &sample,
            &mut CatalogFixture,
            &node.inputs,
            None,
            capacity::MemoryAllowance::new(Some(u128::MAX)),
        );
        for error in [preview.unwrap_err(), replay.err().expect("replay refusal")] {
            match expected {
                None => assert!(matches!(error, Failure::Pending), "{error:?}"),
                Some(message) => assert!(
                    matches!(error, Failure::Encoding(Error::InvalidValue(actual)) if actual == message),
                    "{error:?}",
                ),
            }
        }
    }
}

#[test]
fn delivery_history_doubles_holds_halves_and_replays_a_switch() {
    // Fixture observations stand in for dense production model histories.
    // The test uses the same append, lag and branch replay as real observations.
    let _observations = super::super::delivery::test_observations(|height| {
        let scale = match height {
            1..=8 => 1,
            169..=172 => 2,
            _ => return Delivery::default(),
        };
        Delivery {
            score_work: 720_000_000_000_000 * scale,
            bytes: (1 << 32) * scale,
            positions: 32_768 * scale,
            registrations: 4 * scale,
            ..Delivery::default()
        }
    });
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let mut node = node(&dir, &table);
    let payout = [0x81; 32];
    let mut parent = node.tip().release.block_id;
    for _ in 1..=167 {
        parent = next(&mut node, parent, payout, &[]);
    }
    let h167 = parent;
    let zero = Exponents::default();
    let one = Exponents {
        score: 1,
        data: 1,
        positions: 1,
        registration: 1,
    };
    assert_eq!(node.nodes[&h167].state.capacity.exponents(), zero);
    let a = next(&mut node, h167, payout, &[]);
    node.follow([]).unwrap();
    assert_eq!(node.tip().release.block_id, a);
    assert_eq!(node.tip().capacity.exponents(), one);
    let b = next(&mut node, h167, [0x82; 32], &[]);
    let winner = next(&mut node, b, payout, &[]);
    let switched = node.follow([]).unwrap();
    assert_eq!(switched.common_height, 167);
    assert_eq!(switched.detach, vec![a]);
    assert_eq!(node.tip().capacity.exponents(), one);
    parent = winner;
    for h in 170..=456 {
        parent = next(&mut node, parent, payout, &[]);
        if h == 312 || h == 455 {
            assert_eq!(node.nodes[&parent].state.capacity.exponents(), one);
        }
    }
    node.follow([]).unwrap();
    assert_eq!(node.tip().capacity.exponents(), zero);
}

fn backed_candidate(dir: &Temp, table: &ParameterTable) -> (TinyNode, BlockInput, Hash) {
    backed_candidate_from(node(dir, table), table)
}

pub(super) fn backed_candidate_from<S: CatalogSource + Clone>(
    mut node: Coordinator<S, Fixture>,
    table: &ParameterTable,
) -> (Coordinator<S, Fixture>, BlockInput, Hash) {
    let master = key();
    let payout = account(&master).0;
    let net = Net::new(genesis(table).genesis.network.id(), 0).unwrap();
    let mut parent = node.tip().release.block_id;
    for _ in 1..=144 {
        parent = next(&mut node, parent, payout, &[]);
    }
    let action = mining_grant_action(FIRST_SCORE_BOND);
    let initial = node.nodes[&parent]
        .state
        .ledger
        .ledger()
        .account(payout)
        .unwrap()
        .unwrap()
        .auth
        .is_none();
    let tx = signed_action(net, 145, 0, 500_000, &action, &master, initial);
    parent = next(&mut node, parent, payout, &[tx]);
    let grant = node.nodes[&parent]
        .state
        .ledger
        .ledger()
        .mining_grant(payout)
        .unwrap()
        .unwrap()
        .id;
    let model = node
        .env
        .store
        .read_manifest(node.nodes[&parent].state.release.point.model)
        .unwrap();
    let (start, trained) = register_for(
        &mut node,
        parent,
        &master,
        &model_edit(&model, 0, 1.0, false),
        None,
        None,
    );
    parent = start;
    for _ in 147..=162 {
        parent = next(&mut node, parent, payout, &[]);
    }
    let input = score_block(&node, parent, &trained, &master, payout, Some(grant), false);
    (node, input, payout)
}

#[test]
fn cold_replay_rejects_membership_proof_for_an_honest_row() {
    use super::super::archive;
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let scratch = Temp::new();
    let table = ParameterTable::private_tiny();
    let genesis = genesis(&table).genesis;
    let (mut original, input, _) = backed_candidate(&dir, &table);
    let header = BlockHeader::decode_exact(&input.header).unwrap();
    assert_eq!(header.height, 163);
    original.follow([]).unwrap();
    let prior = original.tip().release;
    let id = original.stage(input).unwrap();
    let panel = original.nodes[&id].panel.as_ref().unwrap();
    let proof = panel.proof(id, 0).unwrap();
    assert_eq!(panel.authenticate(&header, &proof).unwrap(), 0);
    assert!(!panel.dispute(0, &original.env.store, None).unwrap());

    let path = super::spill::input_path(&dir, &original, id);
    let number = original.inputs.record(&id).unwrap().number;
    let original_record = std::fs::read(&path).unwrap();
    let mut record = original_record[..original_record.len() - 32].to_vec();
    assert_eq!(record.pop(), Some(0));
    VarU64(proof.len() as u64).encode(&mut record);
    record.extend(&proof);
    archive::seal_fixture(number, &mut record);
    std::fs::write(&path, &record).unwrap();
    assert!(matches!(original.retained_input(id), Err(Failure::Pending)));
    drop(original);

    let inspect = || {
        Coordinator::fixture_with_access(
            &dir.0,
            &genesis,
            &table,
            CatalogFixture,
            vec![],
            ArchiveAccess::Inspect {
                scratch: &scratch.0,
                reads: &mut crate::node::InspectionReadBudget::with_bytes(u64::MAX),
            },
        )
        .unwrap()
    };
    let reader = inspect();
    assert_eq!(reader.inspection_journal_slot(), Some(number));
    assert_eq!(reader.tip().release, prior);
    assert!(reader.verdict(id, 0).is_none());
    drop(reader);
    archive::restore_journal_copy(&dir.0, number, original_record.as_slice()).unwrap();
    let reopened = Coordinator::fixture(&dir.0, &genesis, &table, CatalogFixture, vec![]).unwrap();
    assert_eq!(reopened.tip().release, prior);
    assert!(reopened.retained_input(id).is_ok());
    assert!(reopened.verdict(id, 0).is_none());
    drop(reopened);

    // An agreeing inventory still cannot establish a score verdict.
    std::fs::write(path, record).unwrap();
    archive::replace_fixture_inventory_row(&dir.0, number);
    assert_eq!(archive::journal_recovery_slot(&dir.0).unwrap(), None);
    let reader = inspect();
    assert!(matches!(
        reader.inspection_failure(),
        Some(Failure::MissingData)
    ));
    assert_eq!(reader.tip().release, prior);
    assert!(reader.verdict(id, 0).is_none());
    assert!(reader.retained_input(id).is_err());
    assert!(matches!(
        Coordinator::fixture(&dir.0, &genesis, &table, CatalogFixture, vec![]),
        Err(Failure::Pending)
    ));
}

#[test]
fn legacy_conversion_waits_for_a_disagreeing_separate_verdict() {
    use super::super::archive;
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let scratch = Temp::new();
    let table = ParameterTable::private_tiny();
    let genesis = genesis(&table).genesis;
    let (mut original, input, _) = backed_candidate(&dir, &table);
    let id = original.stage(input).unwrap();
    original.follow([]).unwrap();
    let pin = original.tip().release;
    let proof = original.nodes[&id]
        .panel
        .as_ref()
        .unwrap()
        .proof(id, 0)
        .unwrap();
    assert!(!original.dispute([7; 32], &proof).unwrap());
    let chain = dir.0.join("chain");
    // On Windows record zero is a redo publication with its
    // `redo-<name>` workspace directory beside it. Only numbered records
    // count, and nothing else may end in `.nbe`.
    let (number, path) = std::fs::read_dir(&chain)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "nbe"))
        .filter_map(|path| {
            let stem = path.file_stem().unwrap().to_str().unwrap();
            match stem.parse::<u64>() {
                Ok(number) => Some((number, path)),
                Err(_) => {
                    let redo = stem.strip_prefix("redo-");
                    assert!(cfg!(windows) && path.is_dir(), "{path:?}");
                    assert!(redo.is_some_and(|name| name.parse::<u64>().is_ok()));
                    None
                }
            }
        })
        .max()
        .unwrap();
    let healthy = std::fs::read(&path).unwrap();
    assert_eq!(&healthy[..2], &[2, 0]);
    drop(original);
    let identity = super::spill::use_legacy_identity(&dir, true);
    let mut damaged = healthy[..healthy.len() - 32].to_vec();
    damaged[1] = 1;
    archive::seal_fixture(number, &mut damaged);
    std::fs::write(path, damaged).unwrap();

    let inspect = || {
        Coordinator::fixture_with_access(
            &dir.0,
            &genesis,
            &table,
            CatalogFixture,
            vec![],
            ArchiveAccess::Inspect {
                scratch: &scratch.0,
                reads: &mut crate::node::InspectionReadBudget::with_bytes(u64::MAX),
            },
        )
        .unwrap()
    };
    let reader = inspect();
    assert!(matches!(
        reader.inspection_failure(),
        Some(Failure::MissingData)
    ));
    assert_eq!(reader.inspection_journal_slot(), Some(number));
    assert_eq!(reader.tip().release, pin);
    assert!(reader.verdict(id, 0).is_none());
    drop(reader);

    assert!(matches!(
        Coordinator::fixture(&dir.0, &genesis, &table, CatalogFixture, vec![]),
        Err(Failure::Pending)
    ));
    assert!(!chain.join("committed-end").exists());
    assert_eq!(&std::fs::read(identity).unwrap()[..10], b"D21-NODE-2");
    archive::restore_journal_copy(&dir.0, number, healthy.as_slice()).unwrap();
    let writer = Coordinator::fixture(&dir.0, &genesis, &table, CatalogFixture, vec![]).unwrap();
    assert_eq!(writer.tip().release, pin);
    assert_eq!(writer.verdict(id, 0).map(|v| v.upheld), Some(false));
}

#[test]
fn incomplete_saved_plan_is_replaced_on_reopen() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let (mut original, input, payout) = backed_candidate(&dir, &table);
    let header = BlockHeader::decode_exact(&input.header).unwrap();
    original.follow([]).unwrap();
    let prior = original.tip().release;
    let enrolled = original.selected_order().unwrap().id_at(146).unwrap();
    let registration = original.nodes[&enrolled].state.registered[0];
    original.stage(input).unwrap();
    original.follow([]).unwrap();
    let sampled = original.budget_status(Some(header.id())).unwrap();
    assert_eq!(
        sampled.checks.unwrap().sampled_classes,
        Some([30, 2, 16, 1])
    );
    next(&mut original, header.id(), payout, &[]);
    let last = original.archive.last_record().unwrap();
    drop(original);

    let id: String = header.id().iter().map(|b| format!("{b:02x}")).collect();
    let path = dir.0.join(format!("chain/{id}.sample"));
    let mut plan = vec![2];
    header.id().encode(&mut plan);
    plan.extend_from_slice(&[1, 1]);
    0u64.encode(&mut plan);
    // The plan is a redo publication on Windows: the damage goes
    // through its journal so the reader meets it in the plan grammar.
    archive::write_journal_fixture(&path, &plan);

    let later = dir.0.join(format!("chain/{last:020}.nbe"));
    let later_bytes = std::fs::read(&later).unwrap();
    archive::write_mutable_fixture(&later, &later_bytes[..1]);
    let scratch = Temp::new();
    let inspected = Coordinator::fixture_with_access(
        &dir.0,
        &genesis(&table).genesis,
        &table,
        CatalogFixture,
        vec![],
        ArchiveAccess::Inspect {
            scratch: &scratch.0,
            reads: &mut crate::node::InspectionReadBudget::from_volume(&dir.0).unwrap(),
        },
    )
    .unwrap();
    assert!(inspected.inspection_incomplete());
    let failure = inspected.inspection_failure();
    assert!(matches!(failure, Some(Failure::MissingData)), "{failure:?}");
    assert_eq!(inspected.tip().release.block_id, header.id());
    assert!(matches!(
        inspected.inspected_plans.get(&header.id()),
        Some(items::CheckPlan::All)
    ));
    let audited = inspected.budget_status(Some(header.id())).unwrap();
    assert_eq!(
        audited.mode,
        nacre_rules::grants::ScoreMode::Backed {
            amount: header.bond
        }
    );
    assert_eq!(audited.mode, sampled.mode);
    assert_eq!(audited.delivery, sampled.delivery);
    assert_eq!(audited.operation_delivery, sampled.operation_delivery);
    assert_eq!(audited.selected.points, sampled.selected.points);
    assert_eq!(audited.selected.total_work(), sampled.selected.total_work());
    let sampled_checks = sampled.checks.unwrap();
    let audit_checks = audited.checks.unwrap();
    assert_eq!(audit_checks.ordinary_q, sampled_checks.ordinary_q);
    assert_eq!(audit_checks.sample_quotas, sampled_checks.sample_quotas);
    assert_eq!(audit_checks.reserved_work, sampled_checks.reserved_work);
    assert_eq!(audit_checks.checked_rows, Some(header.item_count));
    assert_eq!(audit_checks.sampled_classes, None);
    assert_eq!(audit_checks.local_work, Some(audited.selected.total_work()));
    assert!(audit_checks.local_work > sampled_checks.local_work);
    assert!(matches!(
        inspected.budget_status(None),
        Err(Failure::MissingData)
    ));
    assert!(matches!(
        inspected.read(Select::Head),
        Err(Failure::MissingData)
    ));
    let checked = inspected.tip().release;
    assert_eq!(
        inspected
            .read(Select::At(checked.into()))
            .unwrap()
            .release(),
        checked
    );
    assert!(matches!(
        inspected.mining_status(payout, None, None),
        Err(Failure::MissingData)
    ));
    assert!(matches!(
        inspected.mining_exposure(payout, None, None, None),
        Err(Failure::MissingData)
    ));
    assert!(matches!(
        inspected.parent_status([0; 32], None),
        Err(Failure::MissingData)
    ));
    let old = inspected
        .mining_status(payout, None, Some(header.id()))
        .unwrap();
    assert_eq!(old.at.block_id, header.id());
    assert_eq!(old.grant.locked, FIRST_SCORE_BOND);
    assert_eq!(
        inspected
            .mining_exposure(payout, Some(header.id()), None, None)
            .unwrap()
            .items,
        old.exposure
    );
    assert_eq!(std::fs::read(&path).unwrap(), plan);
    drop(inspected);
    archive::write_mutable_fixture(&later, &later_bytes);

    let unchecked = RECOVERY_AUDIT_UNAVAILABLE.with(|unavailable| {
        unavailable.set(true);
        let result = Coordinator::fixture_with_access(
            &dir.0,
            &genesis(&table).genesis,
            &table,
            CatalogFixture,
            vec![],
            ArchiveAccess::Inspect {
                scratch: &scratch.0,
                reads: &mut crate::node::InspectionReadBudget::from_volume(&dir.0).unwrap(),
            },
        );
        unavailable.set(false);
        result.unwrap()
    });
    assert!(matches!(
        unchecked.inspection_failure(),
        Some(Failure::Unverified)
    ));
    assert_eq!(unchecked.tip().release, prior);
    assert!(matches!(
        unchecked.budget_status(None),
        Err(Failure::Unverified)
    ));
    assert!(matches!(
        unchecked.read(Select::Head),
        Err(Failure::Unverified)
    ));
    assert_eq!(
        unchecked
            .read(Select::Height(prior.point.height))
            .unwrap()
            .release(),
        prior
    );
    assert!(matches!(
        unchecked.mining_status(payout, None, None),
        Err(Failure::Unverified)
    ));
    assert!(matches!(
        unchecked.mining_exposure(payout, None, None, None),
        Err(Failure::Unverified)
    ));
    assert!(matches!(
        unchecked.parent_status([0; 32], None),
        Err(Failure::Unverified)
    ));
    assert!(matches!(
        unchecked.budget_status(Some(header.id())),
        Err(Failure::Unverified)
    ));
    let old = unchecked
        .mining_status(payout, None, Some(prior.block_id))
        .unwrap();
    assert_eq!(old.at, prior);
    assert_eq!(old.grant.free, FIRST_SCORE_BOND);
    assert_eq!(old.grant.locked, 0);
    let old_parent = unchecked
        .parent_status(registration.id, Some(prior.block_id))
        .unwrap();
    assert_eq!(old_parent.registration, registration);
    assert!(old_parent.occupied());
    drop(unchecked);

    let reopened = node(&dir, &table);
    assert_eq!(reopened.tip().release.block_id, header.id());
    assert!(matches!(
        reopened.archive.read_plan(&header).unwrap(),
        Some(items::CheckPlan::All)
    ));
}

#[test]
fn missing_model_field_defers_publication_and_child_replay() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let (mut node, input, payout) = backed_candidate(&dir, &table);
    let id = node.stage(input).unwrap();
    let child = payment(&node, id, payout, &[]).unwrap();
    let store = &node.env.store;
    let model = store
        .read_manifest(node.nodes[&id].state.release.point.model)
        .unwrap();
    let (&digest, _) = model
        .fields()
        .iter()
        .find(|(digest, _)| store.chunk_path(**digest).is_file())
        .unwrap();
    let path = store.chunk_path(digest);
    let bytes = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(node.follow([]), Err(Failure::Pending)));
    assert!(matches!(node.stage(child.clone()), Err(Failure::Pending)));
    std::fs::write(path, bytes).unwrap();
    let child_id = node.stage(child).unwrap();
    node.follow([]).unwrap();
    assert_eq!(node.tip().release.block_id, child_id);
}

#[test]
fn a_backed_block_locks_grant_principal_and_returns_it_after_finality() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let (mut node, input, payout) = backed_candidate(&dir, &table);
    let proved = BlockHeader::decode_exact(&input.header).unwrap();
    assert_eq!((proved.height, proved.bond), (163, FIRST_SCORE_BOND));
    let mut wrong = input.clone();
    wrong.header[crate::HEADER_PREFIX_BYTES + 1] ^= 1;
    wrong.header = mine(BlockHeader::decode_exact(&wrong.header).unwrap());
    assert!(node.stage(wrong).is_err());
    let id = node.stage(input).unwrap();
    node.follow([]).unwrap();
    let state = node.tip();
    assert_eq!(state.release.block_id, id);
    assert_eq!(
        state.delivery_mode,
        nacre_rules::grants::ScoreMode::Backed {
            amount: proved.bond
        }
    );
    let locked = state.ledger.ledger().mining_grant(payout).unwrap().unwrap();
    assert_eq!((locked.free, locked.locked), (0, FIRST_SCORE_BOND));
    let backed = node.budget_status(None).unwrap();
    let checks = backed.checks.unwrap();
    assert_eq!(checks.checked_pairs, Some(1));
    assert_eq!(checks.sampled_classes, Some([30, 2, 16, 1]));
    let net = Net::new(genesis(&table).genesis.network.id(), 0).unwrap();
    let master = key();
    let nonce = state
        .ledger
        .ledger()
        .account(payout)
        .unwrap()
        .unwrap()
        .lanes[0];
    let mut close = vec![43];
    locked.id.encode(&mut close);
    let revoke = signed_action(net, 164, nonce, 500_000, &close, &master, false);
    let mut parent = next(&mut node, id, payout, &[revoke]);
    node.follow([]).unwrap();
    let revoked = node
        .mining_status(payout, Some(&stopped(payout, locked.id)), None)
        .unwrap();
    assert_eq!(node.tip().receipts[0].outcome, Outcome::Success);
    assert_eq!(revoked.warning, Some("revoked"));
    assert_eq!(revoked.grant.locked, FIRST_SCORE_BOND);
    assert_eq!(revoked.grant.remaining_risk, FIRST_SCORE_BOND);
    assert_eq!(revoked.exposure[0].closed, None);
    assert_eq!(revoked.exposure[0].rollback_risk, FIRST_SCORE_BOND);
    let new_master = HybridSecretKey::from_seeds(&[12; 32], &[13; 32]).unwrap();
    let rotate = nacre_ledger::AuthorityAction::SetAuth(account(&new_master).1);
    let rotate = signed_action(
        net,
        165,
        nonce + 1,
        500_000,
        &rotate.encode_to_vec(),
        &master,
        false,
    );
    parent = next(&mut node, parent, payout, &[rotate]);
    node.follow([]).unwrap();
    assert_eq!(node.tip().receipts[0].outcome, Outcome::Success);
    let stale = node
        .mining_status(payout, Some(&stopped(payout, locked.id)), None)
        .unwrap();
    assert_eq!(stale.warning, Some("stale-epoch"));
    assert_eq!(stale.exposure, revoked.exposure);
    for _ in 166..=187 {
        parent = next(&mut node, parent, payout, &[]);
    }
    let locked = node.nodes[&parent]
        .state
        .ledger
        .ledger()
        .mining_grant(payout)
        .unwrap()
        .unwrap();
    assert_eq!(locked.locked, FIRST_SCORE_BOND);
    node.follow([]).unwrap();
    let matured = node.budget_status(None).unwrap();
    assert!(backed.selected.points.iter().any(|&points| points > 0));
    assert_eq!(
        matured.window_points.backed,
        backed.selected.points.map(u128::from)
    );
    assert_eq!(matured.window_points.full, [0; 4]);
    let id = next(&mut node, parent, payout, &[]);
    let returned = node.nodes[&id]
        .state
        .ledger
        .ledger()
        .mining_grant(payout)
        .unwrap()
        .unwrap();
    assert_eq!((returned.free, returned.locked), (FIRST_SCORE_BOND, 0));
    assert!(returned.revoked);
    node.follow([]).unwrap();
    let released = node.mining_status(payout, None, None).unwrap();
    assert_eq!(released.grant.remaining_risk, FIRST_SCORE_BOND);
    assert_eq!(released.grant.lost, 0);
    assert_eq!(released.exposure[0].closed, None);
}

struct FundedFiling {
    node: TinyNode,
    parent: Hash,
    master: HybridSecretKey,
    reporter: HybridSecretKey,
    payout: Hash,
    grant: Hash,
    trained: TrainingCase,
    net: Net,
}

fn funded_filing(dir: &Temp, table: &ParameterTable) -> FundedFiling {
    let mut node = node(dir, table);
    let master = key();
    let reporter = HybridSecretKey::from_seeds(&[9; 32], &[10; 32]).unwrap();
    let payout = account(&master).0;
    let reporter_id = account(&reporter).0;
    let net = Net::new(genesis(table).genesis.network.id(), 0).unwrap();
    let mut parent = node.tip().release.block_id;
    for h in 1..=144 {
        parent = next(
            &mut node,
            parent,
            if h <= 6 { reporter_id } else { payout },
            &[],
        );
    }
    let action = mining_grant_action(FIRST_SCORE_BOND);
    let setup = signed_action(net, 145, 0, 500_000, &action, &master, true);
    parent = next(&mut node, parent, payout, &[setup]);
    let grant = node.nodes[&parent]
        .state
        .ledger
        .ledger()
        .mining_grant(payout)
        .unwrap()
        .unwrap()
        .id;
    let model = node
        .env
        .store
        .read_manifest(node.nodes[&parent].state.release.point.model)
        .unwrap();
    let (start, trained) = register(
        &mut node,
        parent,
        &master,
        &model_edit(&model, 0, 1.0, false),
        None,
    );
    parent = start;
    for _ in 147..=162 {
        parent = next(&mut node, parent, payout, &[]);
    }

    FundedFiling {
        node,
        parent,
        master,
        reporter,
        payout,
        grant,
        trained,
        net,
    }
}

#[test]
fn c06_mining_status_is_bound_to_the_checked_candidate() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let FundedFiling {
        mut node,
        parent,
        master,
        payout,
        grant,
        trained,
        ..
    } = funded_filing(&dir, &table);
    node.follow([]).unwrap();
    let checked = node.tip();
    assert_eq!(checked.release.block_id, parent);
    let ledger = checked.ledger.ledger();
    let entry = ledger.mining_grant(payout).unwrap().unwrap();
    let terms = checked.rules.terms.mining;
    let reward = checked.ledger.next_improvement_subsidy().unwrap();

    let status = node.mining_status(payout, None, None).unwrap();
    assert_eq!(status.candidate, MiningCandidateStatus::default());
    assert_eq!(status.warning, Some("unavailable"));
    assert_eq!(status.grant.current, Some(grant));
    assert_eq!(status.grant.configured, None);
    assert_eq!(status.grant.usable_bond, 0);

    let stopped = stopped(payout, grant);
    let status = node.mining_status(payout, Some(&stopped), None).unwrap();
    assert_eq!(status.candidate.active, Some(false));
    assert_eq!(status.candidate.mode, Some(MiningMode::Idle));
    assert_eq!(status.candidate.template, None);
    assert_eq!(status.candidate.required, Some(0));
    assert_eq!(status.candidate.bond, Some(0));
    assert_eq!(status.candidate.return_height, None);
    assert_eq!(status.grant.configured, Some(grant));
    assert_eq!(status.grant.usable_bond, 0);
    assert_eq!(status.warning, None);

    let idle = MiningObservation {
        activity: MiningActivity::Idle,
        ..stopped
    };
    let running_idle = node.mining_status(payout, Some(&idle), None).unwrap();
    assert_eq!(
        running_idle.candidate,
        MiningCandidateStatus {
            active: Some(true),
            ..status.candidate
        }
    );
    assert_eq!(running_idle.grant.usable_bond, 0);

    let backed = score_block(&node, parent, &trained, &master, payout, Some(grant), false);
    let backed_header = BlockHeader::decode_exact(&backed.header).unwrap();
    let full = score_block(&node, parent, &trained, &master, payout, None, false);
    let full_header = BlockHeader::decode_exact(&full.header).unwrap();
    let rowless = payment(&node, parent, payout, &[]).unwrap();
    let rowless_header = BlockHeader::decode_exact(&rowless.header).unwrap();
    let pin = node.read(Select::Head).unwrap();
    assert_eq!(pin.release(), checked.release);
    let replay = |header: &BlockHeader, tips, key| {
        CandidateObservation::from_versioned_replay(
            &pin,
            Some(grant),
            &crate::HeaderEnvelope::new(crate::BlockVersion::Prepared, header.clone()),
            ledger,
            terms,
            (reward, tips),
            key,
        )
    };
    let observe = |observation: MiningObservation<'_>| {
        node.mining_status(payout, Some(&observation), None)
            .unwrap()
    };
    fn running<'a>(
        payout: Hash,
        grant: Hash,
        header: &'a BlockHeader,
        replay: &'a CandidateObservation<'a>,
    ) -> MiningObservation<'a> {
        MiningObservation {
            payout,
            configured: Some(grant),
            activity: MiningActivity::Candidate { header, replay },
        }
    }
    for (header, mode, required, bond, due, usable) in [
        (
            &backed_header,
            MiningMode::Backed,
            FIRST_SCORE_BOND,
            FIRST_SCORE_BOND,
            Some(188),
            FIRST_SCORE_BOND,
        ),
        (
            &full_header,
            MiningMode::Full,
            FIRST_SCORE_BOND,
            0,
            None,
            FIRST_SCORE_BOND,
        ),
        (&rowless_header, MiningMode::Rowless, 0, 0, None, 0),
    ] {
        let evidence = replay(header, 0, Some(entry.key.as_slice()));
        let mut zero_nonce = header.clone();
        zero_nonce.nonce = 0;
        let status = observe(running(payout, grant, header, &evidence));
        assert_eq!(status.at, checked.release);
        assert_eq!(status.payout, payout);
        assert_eq!(status.candidate.active, Some(true));
        assert_eq!(status.candidate.mode, Some(mode));
        assert_eq!(status.candidate.template, Some(zero_nonce.id()));
        assert_eq!(status.candidate.required, Some(required));
        assert_eq!(status.candidate.bond, Some(bond));
        assert_eq!(status.candidate.return_height, due);
        assert_eq!(status.candidate.post_tx_free, Some(FIRST_SCORE_BOND));
        assert_eq!(status.grant.usable_bond, usable);
        assert_eq!(status.warning, None);
        let exposure = node
            .mining_exposure(payout, Some(status.at.block_id), None, None)
            .unwrap();
        assert_eq!(status.exposure, exposure.items);
    }

    let unavailable = replay(&full_header, 0, None);
    let status = observe(running(payout, grant, &full_header, &unavailable));
    assert_eq!(status.candidate.required, Some(FIRST_SCORE_BOND));
    assert_eq!(status.candidate.bond, Some(0));
    assert_eq!(status.grant.usable_bond, 0);
    assert_eq!(status.warning, Some("unavailable"));

    // A fake host replay supplies a different actual tip total for this template.
    let tipped = replay(&full_header, 600_000, Some(entry.key.as_slice()));
    let status = observe(running(payout, grant, &full_header, &tipped));
    let required = terms.required(reward, 600_000).unwrap();
    assert!(required > FIRST_SCORE_BOND);
    assert_eq!(status.candidate.required, Some(required));
    assert_eq!(status.candidate.bond, Some(0));
    assert_eq!(status.grant.usable_bond, 0);
    assert_eq!(status.warning, Some("short-grant"));

    let mut stale_post = ledger.clone();
    let mut owner = stale_post.account(payout).unwrap().unwrap();
    owner.auth_epoch += 1;
    stale_post.update_account(payout, owner).unwrap();
    let evidence = CandidateObservation::from_versioned_replay(
        &pin,
        Some(grant),
        &crate::HeaderEnvelope::new(crate::BlockVersion::Prepared, full_header.clone()),
        &stale_post,
        terms,
        (reward, 0),
        Some(&entry.key),
    );
    let status = observe(running(payout, grant, &full_header, &evidence));
    assert_eq!(status.grant.free, FIRST_SCORE_BOND);
    assert_eq!(status.candidate.post_tx_free, Some(FIRST_SCORE_BOND));
    assert_eq!(status.grant.usable_bond, 0);
    assert_eq!(status.warning, Some("stale-epoch"));

    let evidence = replay(&full_header, 0, Some(entry.key.as_slice()));
    let mut changed = full_header.clone();
    changed.nonce ^= 1;
    assert_eq!(
        observe(running(payout, grant, &changed, &evidence))
            .grant
            .usable_bond,
        FIRST_SCORE_BOND
    );
    changed.receipt_root[0] ^= 1;
    for observation in [
        running(payout, grant, &changed, &evidence),
        MiningObservation {
            configured: Some([0x56; 32]),
            ..running(payout, grant, &full_header, &evidence)
        },
    ] {
        let status = observe(observation);
        assert_eq!(status.warning, Some("stale-template"));
        assert_eq!(status.candidate.template, None);
        assert_eq!(status.candidate.required, None);
        assert_eq!(status.grant.usable_bond, 0);
    }
    let status = observe(MiningObservation {
        payout: [0x57; 32],
        ..running(payout, grant, &full_header, &evidence)
    });
    assert_eq!(status.warning, Some("unavailable"));
    assert_eq!(status.grant.configured, None);
    assert_eq!(status.candidate.active, None);

    let observation = running(payout, grant, &full_header, &evidence);
    let new_parent = node.stage(rowless).unwrap();
    node.follow([]).unwrap();
    let stale = node
        .mining_status(payout, Some(&observation), None)
        .unwrap();
    assert_eq!(stale.at.block_id, new_parent);
    assert_eq!(stale.warning, Some("stale-template"));
    assert_eq!(stale.grant.usable_bond, 0);
    let historical = node
        .mining_status(payout, Some(&observation), Some(parent))
        .unwrap();
    assert_eq!(historical.at, checked.release);
    assert_eq!(historical.candidate.mode, Some(MiningMode::Idle));
    assert_eq!(historical.grant.usable_bond, 0);
}

pub(super) fn check_named_sibling_prefix() {
    check_named_sibling_prefix_with_gain(None);
}

pub(super) fn check_named_sibling_prefix_with_gain(gain: Option<u64>) {
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let FundedFiling {
        mut node,
        parent,
        master,
        reporter,
        payout,
        grant,
        trained,
        net,
    } = funded_filing(&dir, &table);

    let mut sibling = score_block(&node, parent, &trained, &master, payout, Some(grant), true);
    let (mut header, mut evidence) = item_evidence(&node, parent, &sibling);
    if let Some(gain) = gain {
        header.gain = gain;
    }
    header.state = [0; 32];
    attest_score(&mut header, grant);
    let work_key = node.prefix(parent).unwrap().next_work_key().unwrap();
    sibling.header = crate::work::mine_for_test(header, &work_key).encode_to_vec();
    let target = h(HashContext::BlockHeader, &sibling.header);
    evidence[2..34].copy_from_slice(&target);

    let staged = node.stage(sibling.clone());
    if gain.is_some() {
        assert!(staged.is_err());
    } else {
        assert!(matches!(
            staged,
            Err(Failure::Invalid("header commitments"))
        ));
    }
    let mut action = vec![55];
    action.extend(&evidence);
    let filing = signed_action(net, 163, 0, 500_000, &action, &reporter, true);
    assert!(matches!(
        payment(&node, parent, payout, std::slice::from_ref(&filing)),
        Err(Failure::Pending)
    ));
    // A partial copy with only unrelated bytes takes no slot, so the correct
    // copy still fills it and the filing replays.
    assert_eq!(sibling.payloads.len(), 1);
    let stray = vec![7u8; 16];
    let mut partial = sibling.clone();
    partial.payloads =
        std::collections::BTreeMap::from([(h(HashContext::EditPayload, &stray), stray)]);
    assert_eq!(node.retain_sibling(partial).unwrap(), target);
    assert!(node.inputs.load(&target).unwrap().payloads.is_empty());
    let named = sibling.payloads.clone();
    assert_eq!(node.retain_sibling(sibling).unwrap(), target);
    assert_eq!(node.inputs.load(&target).unwrap().payloads, named);
    assert!(!node.nodes.contains_key(&target));
    let replacement = next(&mut node, parent, payout, &[filing]);
    node.follow([]).unwrap();
    assert_eq!(node.tip().release.block_id, replacement);
    assert!(node.verdict(target, 0).unwrap().upheld);
    assert_eq!(node.tip().receipts[0].outcome, Outcome::Success);
    assert!(node.tip().score_work > 0);
}

#[test]
fn c04_pinned_loss_and_reversible_close_or_collection_at_509() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let mut node = node(&dir, &table);
    let master = key();
    let reporter = HybridSecretKey::from_seeds(&[9; 32], &[10; 32]).unwrap();
    let payout = account(&master).0;
    let reporter_id = account(&reporter).0;
    let net = Net::new(genesis(&table).genesis.network.id(), 0).unwrap();
    let mut parent = node.tip().release.block_id;
    for height in 1..460 {
        let producer = if height <= 16 { reporter_id } else { payout };
        parent = next(&mut node, parent, producer, &[]);
    }
    let limit = 2 * FIRST_SCORE_BOND;
    let create = mining_grant_action(limit);
    let setup = signed_action(net, 460, 0, 500_000, &create, &master, true);
    parent = next(&mut node, parent, payout, &[setup]);
    let grant = node.nodes[&parent]
        .state
        .ledger
        .ledger()
        .mining_grant(payout)
        .unwrap()
        .unwrap()
        .id;
    let model = node
        .env
        .store
        .read_manifest(node.nodes[&parent].state.release.point.model)
        .unwrap();
    let prepare_filing = |node: &mut TinyNode, mut parent, start: u64, nonce| {
        let (registered, trained) = register(
            node,
            parent,
            &master,
            &model_edit(&model, 0, 1.0, false),
            None,
        );
        parent = registered;
        for _ in start + 1..start + 17 {
            parent = next(node, parent, payout, &[]);
        }
        let target = score_block(node, parent, &trained, &master, payout, Some(grant), true);
        let (header, proof) = item_evidence(node, parent, &target);
        assert_eq!(
            (header.height, header.bond, header.tx_count),
            (start + 17, FIRST_SCORE_BOND, 0)
        );
        node.retain_sibling(target).unwrap();
        let mut action = vec![55];
        action.extend(proof);
        let filing = signed_action(
            net,
            header.height,
            nonce,
            500_000,
            &action,
            &reporter,
            nonce == 0,
        );
        (parent, filing)
    };
    for _ in 461..467 {
        parent = next(&mut node, parent, payout, &[]);
    }
    let (parent_483, first_filing) = prepare_filing(&mut node, parent, 467, 0);
    parent = next(&mut node, parent_483, payout, &[first_filing]);
    for _ in 485..492 {
        parent = next(&mut node, parent, payout, &[]);
    }
    let (h508, second_filing) = prepare_filing(&mut node, parent, 492, 1);
    node.follow([]).unwrap();
    assert_eq!(node.checkpoint().0, 484);
    let before = node
        .mining_status(payout, Some(&stopped(payout, grant)), None)
        .unwrap();
    assert_eq!(
        (before.grant.free, before.grant.locked, before.grant.lost),
        (FIRST_SCORE_BOND, 0, FIRST_SCORE_BOND)
    );
    assert_eq!(before.exposure[0].rollback_risk, FIRST_SCORE_BOND);

    let mut delete = vec![43];
    grant.encode(&mut delete);
    let close = signed_action(net, 509, 1, 500_000, &delete, &master, false);
    let h509 = next(&mut node, h508, payout, &[close]);
    parent = h509;
    for _ in 510..=532 {
        parent = next(&mut node, parent, payout, &[]);
    }
    let h532 = parent;
    node.follow([]).unwrap();
    assert_eq!(node.checkpoint().0, 508);
    for at in [h509, h532] {
        let status = node
            .mining_status(payout, Some(&stopped(payout, grant)), Some(at))
            .unwrap();
        assert_eq!(status.grant.current, None);
        assert_eq!(
            (status.grant.remaining_risk, status.grant.usable_bond),
            (0, 0)
        );
        let closed = status.grant.last_closed.unwrap();
        assert_eq!(closed, status.exposure[0]);
        assert_eq!(
            (closed.lost, closed.returned, closed.rollback_risk),
            (FIRST_SCORE_BOND, FIRST_SCORE_BOND, FIRST_SCORE_BOND)
        );
        assert!(!closed.pinned);
    }
    let alternative = next(&mut node, h508, payout, &[second_filing]);
    // Publish each checked suffix from the common pin to observe both choices.
    assert_eq!(node.switch(alternative, None).unwrap().common_height, 508);
    let restored = node
        .mining_status(payout, Some(&stopped(payout, grant)), None)
        .unwrap();
    assert_eq!(restored.grant.current, Some(grant));
    assert_eq!(
        (restored.grant.remaining_risk, restored.grant.lost),
        (0, limit)
    );
    assert_eq!(
        (
            restored.exposure[0].closed,
            restored.exposure[0].rollback_risk
        ),
        (None, FIRST_SCORE_BOND)
    );
    assert!(restored.grant.last_closed.is_none());

    let exhausted = node.read(Select::Head).unwrap();
    let present = exhausted.mining_summary(payout, None).unwrap().grant;
    assert_eq!(present.current, Some(grant));
    assert_eq!((present.limit, present.lost), (limit, limit));
    assert_eq!(
        (present.free, present.locked, present.remaining_risk),
        (0, 0, 0)
    );
    let absent = exhausted.mining_summary([0xa5; 32], None).unwrap().grant;
    assert_eq!(absent.current, None);
    assert_eq!(
        (absent.limit, absent.lost, absent.remaining_risk),
        (0, 0, 0)
    );

    let h533 = next(&mut node, h532, payout, &[]);
    node.follow([]).unwrap();
    assert_eq!(node.checkpoint(), (509, h509));
    let pinned = node.mining_status(payout, None, None).unwrap();
    assert_eq!(pinned.at.block_id, h533);
    let closed = pinned.grant.last_closed.unwrap();
    assert!(closed.pinned);
    assert_eq!(
        (closed.lost, closed.returned, closed.rollback_risk),
        (FIRST_SCORE_BOND, FIRST_SCORE_BOND, 0)
    );
    let at_pin = node
        .mining_exposure(payout, Some(h509), None, None)
        .unwrap();
    assert_eq!(at_pin.items, vec![closed]);
    let below_pin = node
        .mining_exposure(payout, Some(h508), None, None)
        .unwrap();
    assert_eq!(
        (below_pin.items[0].closed, below_pin.items[0].rollback_risk),
        (None, 0)
    );
}

#[test]
fn same_parent_filing_collects_from_the_restored_grant_once() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let FundedFiling {
        mut node,
        parent,
        master,
        reporter,
        payout,
        grant,
        trained,
        net,
    } = funded_filing(&dir, &table);
    let reporter_id = account(&reporter).0;
    let target = score_block(&node, parent, &trained, &master, payout, Some(grant), true);
    let (header, proof) = item_evidence(&node, parent, &target);
    let mut evidence = vec![55];
    evidence.extend(&proof);
    assert_eq!(evidence.len(), 439);

    // 08 §6.5: receipts are not a sibling predicate. The filing decoder keeps
    // every other header check; ordinary decoding still rejects the root.
    assert_eq!(header.tx_count, 0);
    let mut receipts = header.clone();
    receipts.receipt_root = [1; 32];
    let raw = receipts.encode_to_vec();
    let order_table = &node.nodes[&parent].state.rules.order;
    assert!(BlockHeader::decode_with(&raw, order_table).is_err());
    assert_eq!(
        BlockHeader::decode_filing(&raw, order_table).unwrap(),
        receipts
    );

    // 08 §6.5: an impossible row position is decided from the evidence alone,
    // before the target is known.
    let mut moved = proof.clone();
    moved[42..44].copy_from_slice(&1544u16.to_le_bytes());
    assert_eq!(super::filing::read_proof(&moved).unwrap().1.position, 1544);
    assert!(matches!(
        node.dispute([7; 32], &moved),
        Err(Failure::Invalid("filing position"))
    ));
    let mut unknown = vec![55];
    unknown.extend(&moved);
    unknown[3..35].copy_from_slice(&[0x55; 32]);

    let mut wrong_body = target.clone();
    wrong_body.body.push(0);
    assert!(matches!(
        node.retain_sibling(wrong_body),
        Err(Failure::Pending)
    ));
    let mut wrong_payload = target.clone();
    wrong_payload.payloads.values_mut().next().unwrap().push(0);
    assert!(matches!(
        node.retain_sibling(wrong_payload),
        Err(Failure::Pending)
    ));
    let mut partial = target.clone();
    partial.payloads.clear();
    node.retain_sibling(partial).unwrap();
    let mut wrong_item = proof.clone();
    wrong_item[49] ^= 1;
    assert!(matches!(
        node.dispute([7; 32], &wrong_item),
        Err(Failure::Invalid("filing item"))
    ));
    assert!(matches!(
        node.dispute([7; 32], &proof),
        Err(Failure::Pending)
    ));

    node.mode = Check::MissFirst;
    let disputed = node.stage(target.clone()).unwrap();
    assert_eq!(disputed, header.id());
    let Some(items::CheckPlan::Sample(positions)) = node.archive.read_plan(&header).unwrap() else {
        panic!("missing private plan");
    };
    assert_eq!(node.stage(target.clone()).unwrap(), disputed);
    let mut at = disputed;
    for _ in 164..=186 {
        at = next(&mut node, at, payout, &[]);
    }
    node.follow([]).unwrap();
    assert_eq!(node.checkpoint().0, 162);
    let _next_descendant = next(&mut node, at, payout, &[]);

    // The same complete history can pin the fault if evidence arrives late.
    let past_window = Temp::new();
    let without_plan = Temp::new();
    let journal = past_window.0.join("chain");
    let missing = without_plan.0.join("chain");
    archive::private_dir(&past_window.0).unwrap();
    archive::private_dir(&without_plan.0).unwrap();
    archive::private_dir(&journal).unwrap();
    archive::private_dir(&missing).unwrap();
    for sequence in 0..=node.archive.last_record().unwrap() {
        let name = format!("{sequence:020}.nbe");
        let source = dir.0.join("chain").join(&name);
        std::fs::copy(&source, journal.join(&name)).unwrap();
        std::fs::copy(source, missing.join(name)).unwrap();
    }
    for file in std::fs::read_dir(dir.0.join("chain")).unwrap() {
        let file = file.unwrap();
        let path = file.path();
        let name = file.file_name();
        // A copied journal keeps its committed inventory.
        let committed_metadata = matches!(name.to_str(), Some("commit-index" | "committed-end"));
        if (committed_metadata
            || matches!(
                path.extension().and_then(std::ffi::OsStr::to_str),
                Some("checking" | "sample")
            ))
            && file.file_type().unwrap().is_file()
        {
            std::fs::copy(&path, journal.join(&name)).unwrap();
        }
        if committed_metadata {
            std::fs::copy(path, missing.join(name)).unwrap();
        }
    }
    let rescored = super::tiny_genesis::node(&without_plan, &table);
    assert_eq!(rescored.checkpoint().0, 162);
    assert_eq!(rescored.tip().release.block_id, parent);
    assert!(rescored.excluded.contains(&disputed));
    assert_eq!(rescored.verdict(disputed, 0).unwrap().proof, proof);
    let mut late = super::tiny_genesis::node(&past_window, &table);
    late.follow([]).unwrap();
    assert_eq!(late.checkpoint(), (163, disputed));
    assert!(
        matches!(late.dispute([7; 32], &evidence[1..]), Err(Failure::Conflict(Conflict::ProvenError {height: 163, block_id})) if block_id == disputed)
    );
    assert!(matches!(
        late.mining_exposure(payout, None, None, None),
        Err(Failure::Conflict(Conflict::ProvenError { height: 163, .. }))
    ));

    let start = std::time::Instant::now();
    let mut admitted_at = None;
    let reversal = node
        .follow_with_observers(
            [([7; 32], &evidence[1..])],
            |_| {},
            || admitted_at = Some(std::time::Instant::now()),
        )
        .unwrap();
    let reversed = std::time::Instant::now();
    let admitted_at = admitted_at.expect("evidence processed before branch selection");
    assert_eq!(reversal.common_height, 162);
    assert_eq!(reversal.detach.len(), 24);
    assert_eq!(node.tip().release.block_id, parent);
    assert!(node.excluded.contains(&disputed));
    let filing = signed_action(net, 163, 0, 500_000, &evidence, &reporter, true);
    let replacement = payment(&node, parent, payout, &[filing]).unwrap();
    let collection_started = std::time::Instant::now();
    let replaced = node.stage(replacement).unwrap();
    node.follow([]).unwrap();
    let collection = collection_started.elapsed();
    let state = node.tip();
    assert_eq!(state.release.block_id, replaced);
    assert_eq!(state.receipts[0].outcome, Outcome::Success);
    assert!(node.verdict(header.id(), 0).unwrap().upheld);
    let ledger = state.ledger.ledger();
    let collected = ledger.mining_grant(payout).unwrap().unwrap();
    assert_eq!((collected.free, collected.locked), (0, 0));
    let pending = ledger
        .get(&LedgerKey::ImmatureCredit {
            unlock: 263,
            account: reporter_id,
        })
        .unwrap();
    assert_eq!(
        pending,
        Some(LedgerLeaf::ImmatureCredit(nacre_ledger::ImmatureCredit {
            amount: FIRST_SCORE_BOND / 4
        }))
    );
    println!(
        "funded filing rehearsal verdict_ns={} reversal_ns={} collection_ns={} detached={} credit={}",
        admitted_at.duration_since(start).as_nanos(),
        reversed.duration_since(admitted_at).as_nanos(),
        collection.as_nanos(),
        reversal.detach.len(),
        FIRST_SCORE_BOND / 4,
    );
    let status = node
        .mining_status(payout, Some(&stopped(payout, grant)), None)
        .unwrap();
    assert_eq!(status.exposure[0].lost, FIRST_SCORE_BOND);
    assert_eq!(status.exposure[0].rollback_risk, FIRST_SCORE_BOND);

    let too_late = signed_action(net, 164, 1, 200_000, &evidence, &reporter, false);
    let later = next(&mut node, replaced, payout, &[too_late]);
    assert_eq!(
        node.nodes[&later].state.receipts[0].outcome,
        Outcome::Reverted(0)
    );
    assert_eq!(
        node.nodes[&later]
            .state
            .ledger
            .ledger()
            .mining_grant(payout)
            .unwrap()
            .unwrap(),
        collected
    );
    drop(node);
    let mut recovered = super::tiny_genesis::node(&dir, &table);
    assert_eq!(recovered.tip().release.block_id, replaced);
    assert!(recovered.verdict(disputed, 0).unwrap().upheld);
    assert!(matches!(recovered.archive.read_plan(&header).unwrap(),
        Some(items::CheckPlan::Sample(saved)) if saved == positions));

    // A filing whose position no sibling could satisfy fails at dispatch even
    // though its named target is unavailable.
    let impossible = signed_action(net, 164, 1, 200_000, &unknown, &reporter, false);
    let failed = next(&mut recovered, replaced, payout, &[impossible]);
    assert_eq!(
        recovered.nodes[&failed].state.receipts[0].outcome,
        Outcome::Reverted(0)
    );

    // A path of the wrong depth for its count frames, then fails at dispatch.
    let (_, _, path) = super::filing::read_proof(&proof).unwrap();
    let mut deep = evidence[..evidence.len() - path.encode_to_vec().len()].to_vec();
    1u16.encode(&mut deep);
    0u64.encode(&mut deep);
    1544u64.encode(&mut deep);
    nacre_codec::List::<Hash, 64>::new(vec![[0; 32]; 64])
        .unwrap()
        .encode(&mut deep);
    let deep = signed_action(net, 164, 1, 200_000, &deep, &reporter, false);
    let failed = next(&mut recovered, replaced, payout, &[deep]);
    assert_eq!(
        recovered.nodes[&failed].state.receipts[0].outcome,
        Outcome::Reverted(0)
    );
}

#[test]
fn sibling_payment_review_production_and_reorg() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let FundedFiling {
        mut node,
        parent,
        master,
        reporter,
        payout,
        grant,
        trained,
        net,
    } = funded_filing(&dir, &table);
    node.follow([]).unwrap();

    let reporter_id = account(&reporter).0;
    let pin = node.read(Select::Head).unwrap();
    let head = pin.at();
    let snapshot = pin.snapshot();
    let before = pin.ledger().ledger().spendable(reporter_id).unwrap();
    let time = pin.next_training_block_time().unwrap();
    let policy = nacre_ledger::AuthorityPolicy::from_table(pin.parameters()).unwrap();
    let child = head.height + 1;
    let review = |node: &TinyNode, wire: &[u8]| {
        let signed = nacre_ledger::SignedTx::read(&mut Reader::new(wire), policy).unwrap();
        let tx = nacre_ledger::UnsignedTx::read(signed.core, policy).unwrap();
        node.review_filing(head, &tx, None)
    };

    let make_filing = |node: &mut TinyNode, grant, mismatch| {
        let target = score_block(node, parent, &trained, &master, payout, grant, mismatch);
        let (header, proof) = item_evidence(node, parent, &target);
        node.retain_sibling(target).unwrap();
        let mut action = vec![55];
        action.extend_from_slice(&proof);
        let signed = signed_action(net, child, 0, 500_000, &action, &reporter, true);
        (header.id(), action, signed)
    };
    let (_, _, unbacked) = make_filing(&mut node, None, false);
    assert!(matches!(
        review(&node, &unbacked),
        Err(Failure::Invalid("unbacked filing"))
    ));

    let (equal_target, action, equal_tx) = make_filing(&mut node, Some(grant), false);
    let late = signed_action(net, child + 1, 0, 500_000, &action, &reporter, true);
    assert!(matches!(
        review(&node, &late),
        Err(Failure::Invalid("late filing"))
    ));
    let mut tipped = equal_tx.clone();
    let tip_offset =
        2 + 2 + 8 + 32 + 2 + 8 + 1 + 1 + account(&reporter).1.encode_to_vec().len() + 16;
    tipped[tip_offset] = 1;
    assert!(matches!(
        review(&node, &tipped),
        Err(Failure::Invalid("filing transaction"))
    ));
    let equal_review = review(&node, &equal_tx).unwrap();
    assert_eq!(equal_review.target, equal_target);
    assert_eq!(
        (
            equal_review.comparison,
            equal_review.position,
            equal_review.index
        ),
        (1, 0, 0)
    );
    assert_eq!(equal_review.fee.reserve, 1);
    assert_eq!(equal_review.terms.deposit, 100_000);
    assert_eq!(equal_review.terms.reporter_credit, FIRST_SCORE_BOND / 4);
    assert_eq!(equal_review.terms.principal_burn, FIRST_SCORE_BOND * 3 / 4);
    assert_eq!(equal_review.terms.reporter_unlock, Some(child + 100));

    let (mismatch_target, action, mismatch_tx) = make_filing(&mut node, Some(grant), true);
    assert_eq!(review(&node, &mismatch_tx).unwrap().target, mismatch_target);
    let competing = signed_action(net, child, 1, 500_000, &action, &reporter, false);
    let equal = node
        .prepare_transaction_block(
            snapshot,
            payout,
            time,
            [],
            [equal_tx.as_slice(), competing.as_slice()],
        )
        .unwrap();
    assert_eq!(equal.transactions.receipts.len(), 1);
    assert_eq!(equal.transactions.omitted, [(1, Omission::Inclusion)]);
    assert_eq!(equal.transactions.receipts[0].outcome, Outcome::Success);
    assert_eq!(
        equal.transactions.receipts[0].units,
        equal_review.terms.equal_units
    );

    let mismatch = node
        .prepare_transaction_block(snapshot, payout, time, [], [mismatch_tx.as_slice()])
        .unwrap();
    assert_eq!(
        mismatch.transactions.receipts[0].units,
        equal_review.terms.mismatch_units
    );

    let stage = |node: &mut TinyNode, template: TransactionTemplate| {
        let mut input = template.input;
        let header = BlockHeader::decode_exact(&input.header).unwrap();
        input.header = crate::work::mine_for_test(header, &template.work_key).encode_to_vec();
        node.stage(input).unwrap()
    };
    let equal_id = stage(&mut node, equal);
    node.follow([]).unwrap();
    assert!(matches!(
        review(&node, &mismatch_tx),
        Err(Failure::Invalid("stale filing parent"))
    ));
    let credit = LedgerKey::ImmatureCredit {
        unlock: child + 100,
        account: reporter_id,
    };
    let grant_and_credit = |node: &TinyNode| {
        let tip = node.tip();
        let ledger = tip.ledger.ledger();
        (
            ledger.mining_grant(payout).unwrap().unwrap().free,
            ledger.get(&credit).unwrap(),
        )
    };
    assert_eq!(grant_and_credit(&node), (FIRST_SCORE_BOND, None));
    let equal_tip = node.tip();
    let equal_ledger = equal_tip.ledger.ledger();
    assert_eq!(
        before - equal_ledger.spendable(reporter_id).unwrap(),
        equal_review.fee.deposits
            + nacre_rewards::base_fee(1, equal_review.terms.equal_units).unwrap()
            + equal_review.terms.deposit,
    );

    let mismatch_id = stage(&mut node, mismatch);
    assert_eq!(node.switch(mismatch_id, None).unwrap().detach, [equal_id]);
    assert_eq!(
        grant_and_credit(&node),
        (
            0,
            Some(LedgerLeaf::ImmatureCredit(nacre_ledger::ImmatureCredit {
                amount: FIRST_SCORE_BOND / 4
            }))
        )
    );
    assert_eq!(
        before - node.tip().ledger.ledger().spendable(reporter_id).unwrap(),
        equal_review.fee.deposits
            + nacre_rewards::base_fee(1, equal_review.terms.mismatch_units).unwrap(),
    );
    let alt = next(&mut node, parent, payout, &[]);
    assert_eq!(node.switch(alt, None).unwrap().detach, [mismatch_id]);
    assert_eq!(grant_and_credit(&node), (FIRST_SCORE_BOND, None));
    assert_eq!(
        node.tip().ledger.ledger().spendable(reporter_id).unwrap(),
        before
    );
    assert!(node.tip().receipts.is_empty());
    assert!(node.verdict(mismatch_target, 0).unwrap().upheld);
}

#[test]
fn live_filing_callback_retries() {
    use replay::callback_tests::READ_FAILURES;

    let _work = crate::work::test_work();
    let dir = Temp::new();
    let FundedFiling {
        mut node,
        parent,
        master,
        reporter,
        payout,
        grant,
        trained,
        net,
    } = funded_filing(&dir, &ParameterTable::private_tiny());
    node.follow([]).unwrap();
    let sibling = score_block(&node, parent, &trained, &master, payout, Some(grant), true);
    let (header, proof) = item_evidence(&node, parent, &sibling);
    let target = node.retain_sibling(sibling).unwrap();
    assert_eq!(target, header.id());
    let action = [&[55][..], &proof].concat();
    let txs = [signed_action(
        net, 163, 0, 500_000, &action, &reporter, true,
    )];
    for (index, failure) in READ_FAILURES.into_iter().enumerate() {
        let producer = [index as u8; 32];
        failure.check("filing score", || payment(&node, parent, producer, &txs));
        let clean = payment(&node, parent, producer, &txs).unwrap();
        let header = BlockHeader::decode_exact(&clean.header).unwrap();
        let id = header.id();
        let verdict = node.verdict(target, 0).map(|v| v.proof.clone());
        let records = std::fs::read_dir(dir.0.join("chain")).unwrap().count();
        failure.check("filing score", || node.stage(clean.clone()));
        assert_eq!(node.tip().release.block_id, parent);
        assert!(!node.nodes.contains_key(&id));
        assert!(!node.inputs.contains_key(&id));
        assert_eq!(node.verdict(target, 0).map(|v| v.proof.clone()), verdict);
        assert_eq!(
            std::fs::read_dir(dir.0.join("chain")).unwrap().count(),
            records
        );
        assert_eq!(node.stage(clean).unwrap(), id);
        assert_eq!(node.nodes[&id].state.receipts[0].outcome, Outcome::Success);
        assert_eq!(node.nodes[&id].state.ledger.state().hash(), header.state);
        let verdict = node.verdict(target, 0).unwrap();
        assert!(verdict.upheld);
        assert_eq!(verdict.proof, proof);
        println!("filing {failure:?}: retry selected the same verdict");
    }
}

#[test]
fn funded_bounty_reserves_parent_work_and_settles_a_tagged_edit() {
    let dir = Temp::new();
    let table = ParameterTable::private_tiny()
        .with_values(&[(7, "FreeTrial", 16)])
        .unwrap();
    funded_bounty_archive(&dir, &table, |_, _, _, _| {});
}

fn funded_bounty_archive(
    dir: &Temp,
    table: &ParameterTable,
    before_reveal: impl FnOnce(&mut TinyNode, Hash, Hash, &[Vec<u8>]),
) -> Hash {
    use nacre_ledger::{BountySequence, BountyTerms, BountyTest, LedgerKey, LedgerLeaf};
    let _work = crate::work::test_work();
    let mut node = node(dir, table);
    let master = key();
    let payout = account(&master).0;
    let net = Net::new(genesis(table).genesis.network.id(), 0).unwrap();
    let mut parent = node.tip().release.block_id;
    for _ in 1..120 {
        parent = next(&mut node, parent, payout, &[]);
    }
    let test = BountyTest(
        nacre_codec::List::new(vec![BountySequence {
            ids: nacre_codec::List::new(vec![0; 129]).unwrap(),
            first: 1,
        }])
        .unwrap(),
    );
    let terms = BountyTerms {
        amount: 100_000,
        test_commitment: test.hash(),
        test_cost_units: 72_000_000_000_000,
        min_gain: 1,
        open_until: 138,
        reveal_by: 154,
    };
    let mut open = vec![22];
    terms.encode(&mut open);
    let action = signed_action(net, 120, 0, 500_000, &open, &master, true);
    let tx = nacre_ledger::SignedTx::read(
        &mut Reader::new(&action),
        node.env.rules.terms.authority_policy(),
    )
    .unwrap();
    let id = nacre_codec::h(HashContext::Tx, tx.core);
    let bounty_id = nacre_ledger::CreationCounter::new(id, 0)
        .allocate_object(nacre_ledger::ObjectSpace::Bounty, |_, _| false)
        .unwrap();
    parent = next(&mut node, parent, payout, &[action]);
    let opened = &node.nodes[&parent].state;
    assert_eq!(opened.receipts[0].outcome, Outcome::Success);
    assert_eq!(opened.budget.promised_bounty, 0);
    let opening_supply = opened.ledger.state().supply;
    let entry = opened.ledger.ledger().bounty(bounty_id).unwrap().unwrap();
    assert!(entry.tags.as_slice().is_empty());
    assert_eq!(entry.deposit, 589);

    let model = node
        .env
        .store
        .read_manifest(opened.release.point.model)
        .unwrap();
    let (a, registration) = register_for(
        &mut node,
        parent,
        &master,
        &model_edit(&model, 0, 1.0, false),
        None,
        Some(bounty_id),
    );
    parent = a;
    assert_eq!(
        node.nodes[&a].state.budget.promised_bounty,
        terms.test_cost_units
    );
    let paid = node.nodes[&a].state.registered[0].fee;
    assert_eq!(paid, 1300);
    assert_eq!(
        node.nodes[&a].state.ledger.state().supply,
        opening_supply + nacre_rewards::BLOCK_PAY - paid
    );
    for _ in 122..=137 {
        parent = next(&mut node, parent, payout, &[]);
    }
    let score = score_block(&node, parent, &registration, &master, payout, None, false);
    parent = node.stage(score).unwrap();
    let tagged = node.nodes[&parent]
        .state
        .ledger
        .ledger()
        .bounty(bounty_id)
        .unwrap()
        .unwrap();
    assert_eq!(tagged.tags.as_slice().len(), 1);
    assert_eq!(
        tagged.tags.as_slice()[0].commit,
        registration.opening.commit
    );

    let mut reveal = vec![23];
    bounty_id.encode(&mut reveal);
    test.encode(&mut reveal);
    let action = signed_action(net, 139, 1, 200_000, &reveal, &master, false);
    before_reveal(&mut node, parent, bounty_id, std::slice::from_ref(&action));
    parent = next(&mut node, parent, payout, &[action]);
    let state = &node.nodes[&parent].state;
    assert_eq!(state.receipts[0].outcome, Outcome::Success);
    assert!(state.budget.auxiliary_work > 0);
    let revealed = state.ledger.ledger().bounty(bounty_id).unwrap().unwrap();
    assert!(revealed.revealed);
    assert!(revealed.gains.as_slice()[0] > 0);

    let mut settle = vec![24];
    bounty_id.encode(&mut settle);
    let action = signed_action(net, 140, 2, 400_000, &settle, &master, false);
    parent = next(&mut node, parent, payout, &[action]);
    let state = &node.nodes[&parent].state;
    assert_eq!(state.receipts[0].outcome, Outcome::Success);
    assert!(state.ledger.ledger().bounty(bounty_id).unwrap().is_none());
    let Some(LedgerLeaf::BountyFact(fact)) = state
        .ledger
        .ledger()
        .get(&LedgerKey::BountyFact(bounty_id))
        .unwrap()
    else {
        panic!("missing bounty settlement");
    };
    assert_eq!(
        (
            fact.settled,
            fact.payees.as_slice()[0].account,
            fact.payees.as_slice()[0].amount
        ),
        (140, payout, terms.amount)
    );
    parent = next(&mut node, parent, payout, &[]);
    node.follow([]).unwrap();
    assert_eq!(node.tip().release.block_id, parent);
    assert_eq!(node.tip().budget.promised_bounty, 0);
    parent
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn descriptor_shortage_in_bounty_replay() {
    use crate::node::descriptor_tests::{at, check, child};

    let name = concat!(module_path!(), "::descriptor_shortage_in_bounty_replay");
    if !child(name.strip_prefix("nacre_order::").unwrap()) {
        return;
    }
    let dir = Temp::new();
    let table = ParameterTable::private_tiny()
        .with_values(&[(7, "FreeTrial", 16)])
        .unwrap();
    let head = funded_bounty_archive(&dir, &table, |_, _, _, _| {});
    let genesis = genesis(&table);
    let _work = crate::work::test_work();
    for stage in ["bounty manifest", "scoring field read"] {
        for free in 0..=2 {
            let result = at(stage, free, || {
                Coordinator::fixture(&dir.0, &genesis.genesis, &table, CatalogFixture, vec![])
            });
            if let Some(node) = check(stage, free, 1, result) {
                assert_eq!(node.tip().release.block_id, head);
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn live_bounty_callback_retries() {
    use crate::node::descriptor_tests::{at, check, child};
    use replay::callback_tests::READ_FAILURES;

    let name = concat!(module_path!(), "::live_bounty_callback_retries");
    if !child(name.strip_prefix("nacre_order::").unwrap()) {
        return;
    }
    let dir = Temp::new();
    let table = ParameterTable::private_tiny()
        .with_values(&[(7, "FreeTrial", 16)])
        .unwrap();
    funded_bounty_archive(&dir, &table, |node, parent, bounty, txs| {
        node.follow([]).unwrap();
        assert_eq!(node.tip().release.block_id, parent);
        for (index, failure) in READ_FAILURES.into_iter().enumerate() {
            let producer = [index as u8; 32];
            failure.check("bounty manifest", || payment(node, parent, producer, txs));
            let input = payment(node, parent, producer, txs).unwrap();
            let header = BlockHeader::decode_exact(&input.header).unwrap();
            let id = header.id();
            let records = std::fs::read_dir(dir.0.join("chain")).unwrap().count();
            failure.check("bounty manifest", || node.stage(input.clone()));
            assert_eq!(node.tip().release.block_id, parent);
            assert!(!node.nodes.contains_key(&id));
            assert!(!node.inputs.contains_key(&id));
            assert_eq!(
                std::fs::read_dir(dir.0.join("chain")).unwrap().count(),
                records
            );
            assert!(
                !node
                    .tip()
                    .ledger
                    .ledger()
                    .bounty(bounty)
                    .unwrap()
                    .unwrap()
                    .revealed
            );
            assert_eq!(node.stage(input).unwrap(), id);
            let state = &node.nodes[&id].state;
            assert_eq!(state.receipts[0].outcome, Outcome::Success);
            assert_eq!(state.ledger.state().hash(), header.state);
            assert!(
                state
                    .ledger
                    .ledger()
                    .bounty(bounty)
                    .unwrap()
                    .unwrap()
                    .revealed
            );
            println!("bounty {failure:?}: retry matched the clean reveal");
        }

        let input = payment(node, parent, [0x51; 32], txs).unwrap();
        let header = BlockHeader::decode_exact(&input.header).unwrap();
        let result = at("scoring field read", 0, || node.stage(input.clone()));
        check("live bounty scoring field read", 0, 1, result);
        assert!(!node.nodes.contains_key(&header.id()));
        assert_eq!(node.stage(input).unwrap(), header.id());
    });
}

#[test]
fn pilot_template_bounds_repeated_registration_intake() {
    let table = ParameterTable::private_tiny();
    let dir = Temp::new();
    let node = node(&dir, &table);
    let head = node.read(Select::Head).unwrap().snapshot();
    let release = node.tip().release;
    let model = node.env.store.read_manifest(release.point.model).unwrap();
    let edit = model_edit(&model, 0, 0.25, false);
    let signed = signed_training(&node, head.head.block_id, &key(), &edit, None, None);
    let time = genesis(&table).genesis.time_ms + 600_000;
    let payout = [1; 32];
    let repeated = |count| std::iter::repeat_n(signed.signed.as_slice(), count);

    let entries = 1024;
    for count in [entries - 1, entries] {
        let (_, _, _, registered) = node
            .prepare_registration_block_with_budget(
                head,
                payout,
                time,
                repeated(count),
                entries,
                usize::MAX,
            )
            .unwrap();
        assert_eq!(registered, [signed.opening.commit]);
    }

    let mut consumed = 0;
    let result = node.prepare_registration_block_with_budget(
        head,
        payout,
        time,
        repeated(20_000).inspect(|_| consumed += 1),
        entries,
        usize::MAX,
    );
    assert!(
        matches!(
            result,
            Err(Failure::StagingCapacity("registration queue entries"))
        ),
        "expected the attempt limit to stop intake after 1025 reads, consumed {consumed}"
    );
    assert_eq!(consumed, 1025);

    let len = signed.signed.len();
    let mut consumed = 0;
    let result = node.prepare_registration_block_with_budget(
        head,
        payout,
        time,
        repeated(20_000).inspect(|_| consumed += 1),
        20_000,
        2 * len,
    );
    assert!(matches!(
        result,
        Err(Failure::StagingCapacity("registration queue bytes"))
    ));
    assert_eq!(consumed, 3);

    let (_, _, _, registered) = node
        .prepare_registration_block_with_budget(
            head,
            payout,
            time,
            repeated(1025),
            1025,
            1025 * len,
        )
        .unwrap();
    assert_eq!(registered, [signed.opening.commit]);
}

#[test]
fn scheduled_rejection_cancels_the_live_turn_and_restarts_the_trial_calendar() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny()
        .with_values(&[(6, "InitialWork", 1)])
        .unwrap();
    let bundle = genesis(&table);
    let mut origin = node(&dir, &table);
    let payout = [0x81; 32];
    let start = origin.tip().release;
    let model = origin.env.store.read_manifest(start.point.model).unwrap();
    let edit = model_edit(&model, 0, 1.0, false);
    let author = key();
    let (a, registration) = register(
        &mut origin,
        start.block_id,
        &author,
        &edit,
        Some(start.point.model),
    );
    let mut inputs = vec![origin.retained_input(a).unwrap()];
    let mut parent = a;
    for _ in 2..=7 {
        parent = next(&mut origin, parent, payout, &[]);
        inputs.push(origin.retained_input(parent).unwrap());
    }

    let proposal = [0x6d; 32];
    let mut preimage = vec![1, 0];
    bundle.genesis.network.id().encode(&mut preimage);
    0u32.encode(&mut preimage);
    8u64.encode(&mut preimage);
    proposal.encode(&mut preimage);
    0u32.encode(&mut preimage);
    let digest = h(HashContext::ForkId, &preimage);
    let rejected = Rejection {
        activation: 8,
        parent,
        proposal,
        digest,
        artifact: None,
    };
    let other = Temp::new();
    let mut node = Coordinator::fixture(
        &other.0,
        &bundle.genesis,
        &table,
        CatalogFixture,
        vec![rejected.clone()],
    )
    .unwrap();
    assert_eq!(
        super::super::archive::InspectionSnapshot::capture(&other.0, Some(u128::MAX))
            .unwrap()
            .selected_rejections(bundle.genesis.hash())
            .unwrap(),
        vec![rejected]
    );
    for input in inputs {
        node.stage(input).unwrap();
    }
    node.follow([]).unwrap();
    assert_eq!(node.read(Select::Head).unwrap().at().height, 7);
    let mut delay = mining::DelayQueue::default();
    let jobs = delay.refresh(&node).unwrap();
    assert_eq!(
        jobs.iter().map(mining::DelayJob::start).collect::<Vec<_>>(),
        [1, 2, 3]
    );
    delay
        .complete(&node, &jobs[0], jobs[0].generate().unwrap())
        .unwrap();
    assert!(delay.eligible(&node, 1).unwrap().is_some());
    assert!(delay.landing(&node, 1).unwrap().is_none());
    let late = jobs[1].generate().unwrap();

    let transition = next(&mut node, parent, payout, &[]);
    assert!(delay.eligible(&node, 1).unwrap().is_some());
    node.follow([]).unwrap();
    assert_eq!(node.tip().release.block_id, transition);
    assert!(delay.eligible(&node, 1).unwrap().is_none());
    assert!(matches!(
        delay.complete(&node, &jobs[1], late.clone()),
        Err(Failure::NotFound)
    ));
    assert!(delay.refresh(&node).unwrap().is_empty());
    assert_eq!(delay.active_jobs(), 0);
    assert!(matches!(
        delay.complete(&node, &jobs[1], late),
        Err(Failure::NotFound)
    ));

    let before = node.read(Select::Height(7)).unwrap();
    assert!(matches!(before.training_wire(8), Err(Failure::NotFound)));
    let at_transition = node.read(Select::Head).unwrap();
    assert!(matches!(
        at_transition.training_wire(8),
        Err(Failure::NotFound)
    ));
    let fresh = at_transition.training_wire(9).unwrap();
    assert_eq!(fresh.attempt.anchor, transition);
    assert_eq!(fresh.attempt.start, 9);
    assert_eq!(fresh.attempt.trial, 0);
    assert_ne!(fresh.attempt.net.fork_id(), 0);
    assert_eq!(
        at_transition
            .training_wire(1)
            .unwrap()
            .attempt
            .net
            .fork_id(),
        0
    );
    let status = node
        .parent_status(registration.opening.commit, None)
        .unwrap();
    assert_eq!(
        status,
        parent_status::with_oracle(&at_transition, registration.opening.commit).unwrap()
    );
    assert_eq!(status.attempt, TrainingResult::Cancelled);
    assert!(!status.occupied());
    assert_eq!(status.link(), "cancelled");
    assert!(status.observed.is_none());
    assert_eq!(status.deadline.anchor, start.block_id);
    assert_eq!(status.deadline.heights.b, 18);
    assert!(node.tip().windows.is_empty());
    assert!(node.tip().trial_exams.is_empty());
    let prefix = node.prefix(transition).unwrap();
    let (trial, terms) = prefix.opening().unwrap();
    assert_eq!(
        (trial.heights.a, trial.heights.j, trial.heights.b),
        (9, 0, 26)
    );
    assert_ne!(terms.context.net.1, 0);
    let (retry, registration) = register(&mut node, transition, &author, &edit, None);
    assert_eq!(
        node.nodes[&retry].state.registered[0].id,
        registration.opening.commit
    );
    let mut child = retry;
    for height in 9..13 {
        node.follow([]).unwrap();
        let pin = node.read(Select::Head).unwrap();
        assert_eq!((pin.at().height, pin.at().block_id), (height, child));
        assert!(delay.refresh(&node).unwrap().is_empty());
        assert_eq!(delay.active_jobs(), 0);
        child = next(&mut node, child, payout, &[]);
    }
    node.follow([]).unwrap();
    let pin = node.read(Select::Head).unwrap();
    assert_eq!((pin.at().height, pin.at().block_id), (13, child));
    let [job]: [mining::DelayJob; 1] = delay.refresh(&node).unwrap().try_into().unwrap();
    assert_eq!(job.start(), 9);
    assert_eq!(pin.trial(job.start()).unwrap().anchor, transition);
    delay
        .complete(&node, &job, job.generate().unwrap())
        .unwrap();
    assert!(delay.eligible(&node, 9).unwrap().is_none());
    for _ in 14..=15 {
        child = next(&mut node, child, payout, &[]);
    }
    node.follow([]).unwrap();
    assert_eq!(node.read(Select::Head).unwrap().at().block_id, child);
    let result = delay.eligible(&node, 9).unwrap().unwrap();
    let draw = node.read(Select::Height(13)).unwrap().at();
    assert_eq!(
        (result.anchor, result.draw_block),
        (transition, draw.block_id)
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn descriptor_shortage_in_scored_replay() {
    use crate::node::descriptor_tests::{RESERVATION_DESCRIPTORS, at, check, child};

    let name = concat!(module_path!(), "::descriptor_shortage_in_scored_replay");
    if !child(name.strip_prefix("nacre_order::").unwrap()) {
        return;
    }
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let (mut original, input, _) = backed_candidate(&dir, &table);
    let header = BlockHeader::decode_exact(&input.header).unwrap();
    original.follow([]).unwrap();
    let enrolled = original.selected_order().unwrap().id_at(146).unwrap();
    let index = original.archive.registration_path(enrolled);
    let head = original.stage(input).unwrap();
    original.follow([]).unwrap();

    let id: String = head.iter().map(|b| format!("{b:02x}")).collect();
    let plan = dir.0.join(format!("chain/{id}.sample"));
    let sample = std::fs::read(&plan).unwrap();
    assert!(matches!(
        original.archive.read_plan(&header).unwrap(),
        Some(items::CheckPlan::Sample(_))
    ));
    let original_coverage = original
        .read_status()
        .unwrap()
        .score_check_coverage()
        .unwrap();
    assert!(matches!(
        original_coverage,
        ScoreCheckCoverage::Sampled { .. }
    ));
    drop(original);

    let genesis = genesis(&table);
    let reopen = || Coordinator::fixture(&dir.0, &genesis.genesis, &table, CatalogFixture, vec![]);
    for (stage, limit) in [
        ("scoring plan open", 1),
        ("registration reserve", RESERVATION_DESCRIPTORS),
        ("registration create", 1),
        ("registration sync", 1),
        ("model pin", 1),
        ("registration manifest", 1),
        ("model field write", 2),
        ("model manifest write", 2),
        ("delivery field read", 1),
        ("scoring field read", 1),
    ] {
        for free in [limit - 1, limit, limit + 1] {
            if stage.starts_with("registration r") || stage == "registration create" {
                std::fs::remove_file(&index).unwrap();
            }
            if stage == "scoring field read" {
                std::fs::remove_file(&plan).unwrap();
            }
            let result = at(stage, free, reopen);
            if let Some(node) = check(stage, free, limit, result) {
                assert_eq!(node.tip().release.block_id, head);
                if stage == "scoring plan open" {
                    let pin = node.read_status().unwrap();
                    let coverage = at(stage, free, || pin.score_check_coverage());
                    assert!(
                        check("scoring plan coverage", free, limit, coverage).unwrap()
                            == original_coverage
                    );
                }
            }
            if stage == "registration reserve" || stage == "registration create" {
                assert_eq!(index.is_file(), free >= limit);
                if !index.is_file() {
                    drop(reopen().unwrap());
                }
            }
            if stage == "scoring field read" {
                assert_eq!(plan.is_file(), free >= limit);
                if !plan.is_file() {
                    std::fs::write(&plan, &sample).unwrap();
                }
            } else {
                assert_eq!(std::fs::read(&plan).unwrap(), sample);
            }
        }
    }
    let node = reopen().unwrap();
    let pin = node.read_status().unwrap();
    // The full audit from the last successful row repaired the absent plan.
    let result = at("scoring plan open", 0, || pin.score_check_coverage());
    check("scoring plan coverage", 0, 1, result);
    assert_eq!(
        pin.score_check_coverage().unwrap(),
        ScoreCheckCoverage::Full {
            rows: header.item_count
        },
    );
    drop(node);
    std::fs::write(&plan, b"malformed plan").unwrap();
    let node = reopen().unwrap();
    assert_eq!(
        node.read_status().unwrap().score_check_coverage().unwrap(),
        ScoreCheckCoverage::Full {
            rows: header.item_count
        },
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn descriptor_shortage_in_recovery_writes() {
    use crate::node::descriptor_tests::{at, check, child};
    use nacre_host::sampled_descriptors;

    let name = concat!(module_path!(), "::descriptor_shortage_in_recovery_writes");
    if !child(name.strip_prefix("nacre_order::").unwrap()) {
        return;
    }
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let FundedFiling {
        mut node,
        parent,
        master,
        payout,
        grant,
        trained,
        ..
    } = funded_filing(&dir, &table);
    let target = score_block(&node, parent, &trained, &master, payout, Some(grant), true);
    node.mode = Check::MissFirst;
    let disputed = node.stage(target).unwrap();
    node.follow([]).unwrap();
    assert_eq!(node.tip().release.block_id, disputed);
    drop(node);
    let id: String = disputed.iter().map(|b| format!("{b:02x}")).collect();
    let chain = dir.0.join("chain");
    std::fs::remove_file(chain.join(format!("{id}.sample"))).unwrap();
    let files = || {
        std::fs::read_dir(&chain)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "nbe"))
            .collect::<BTreeSet<_>>()
    };
    let original = files();
    let inventory = inventory_snapshot(&dir.0);
    let genesis = genesis(&table);
    let reopen = || Coordinator::fixture(&dir.0, &genesis.genesis, &table, CatalogFixture, vec![]);
    for (stage, limit) in [
        ("recovery verdict", sampled_descriptors(2)),
        ("reselection exam sync", 1),
        // The verdict already reserved a batch on this replay.
        ("recovery head", sampled_descriptors(2)),
    ] {
        for free in [limit - 1, limit, limit + 1] {
            let result = at(stage, free, reopen);
            if let Some(recovered) = check(stage, free, limit, result) {
                assert_eq!(recovered.tip().release.block_id, parent);
            }
            for path in files().difference(&original) {
                std::fs::remove_file(path).unwrap();
            }
            restore_inventory(&dir.0, &inventory);
        }
    }
    assert_eq!(reopen().unwrap().tip().release.block_id, parent);
}

#[cfg(unix)]
pub(super) fn disk_boundary<T>(stage: &'static str, delta: i64, run: impl FnOnce() -> T) -> T {
    use std::{cell::Cell, rc::Rc};

    let required = Rc::new(Cell::new(None));
    let sampled = required.clone();
    let result = super::super::archive::with_disk_sample(
        move |path, bytes| {
            if path.ends_with(stage) && sampled.get().is_none() {
                sampled.set(Some(bytes));
                Ok(u128::from(bytes.checked_add_signed(delta).unwrap()))
            } else {
                Ok(u128::from(bytes))
            }
        },
        run,
    );
    let bytes = required
        .get()
        .expect("selected reservation must be sampled");
    println!("{stage}: required={bytes}, delta={delta}");
    result
}

#[cfg(unix)]
fn check_disk_retry<T>(
    stage: &'static str,
    delta: i64,
    mut call: impl FnMut() -> Result<T>,
) -> Result<T> {
    use super::super::archive::with_disk_sample;

    let result = disk_boundary(stage, delta, &mut call);
    if delta < 0 {
        assert!(
            matches!(result, Err(Failure::DiskShortage { .. })),
            "{stage}"
        );
        with_disk_sample(|_, bytes| Ok(u128::from(bytes)), call)
    } else {
        result
    }
}

#[cfg(unix)]
#[test]
fn running_chain_and_upgrade_writes_retry_after_disk_shortage() {
    use super::super::archive::{REGISTRATION_DIR, with_disk_sample};

    let _work = crate::work::test_work();
    let table = ParameterTable::private_tiny();
    let bundle = genesis(&table);
    let raw = bundle.rules.encode_to_vec();
    for delta in [-1, 0, 1] {
        with_disk_sample(
            |_, bytes| Ok(u128::from(bytes)),
            || {
                let dir = Temp::new();
                let mut node =
                    Coordinator::fixture(&dir.0, &bundle.genesis, &table, CatalogFixture, vec![])
                        .unwrap();
                let origin = parent_id(&node);
                let input = ordinary(&node, origin, 1, &[]).unwrap();
                let first = check_disk_retry("chain", delta, || node.retain_sibling(input.clone()))
                    .unwrap();
                assert_eq!(
                    check_disk_retry("chain", delta, || node.stage(input.clone())).unwrap(),
                    first
                );
                check_disk_retry("chain", delta, || {
                    let result = node.follow([]);
                    if result.is_err() {
                        assert_eq!(parent_id(&node), origin);
                    }
                    result
                })
                .unwrap();
                assert_eq!(parent_id(&node), first);

                let model = node
                    .env
                    .store
                    .read_manifest(node.tip().release.point.model)
                    .unwrap();
                let (registered, _) = register(
                    &mut node,
                    first,
                    &key(),
                    &model_edit(&model, 0, 1.0, false),
                    None,
                );
                let index = node.archive.registration_path(registered);
                let mut publish = || {
                    let result = node.follow([]);
                    if result.is_err() {
                        assert_eq!(parent_id(&node), first);
                        assert!(!index.exists());
                    }
                    result
                };
                check_disk_retry(REGISTRATION_DIR, delta, &mut publish).unwrap();
                assert_eq!(parent_id(&node), registered);
                assert!(index.is_file());

                check_disk_retry("upgrades", delta, || {
                    node.stage_upgrade_object(41, bundle.genesis.rules, &raw)
                })
                .unwrap();

                let selected = advance(&mut node, registered, 25, 1);
                node.follow([]).unwrap();
                assert_eq!(parent_id(&node), selected);
                assert_eq!(node.checkpoint().0, 1);
                let competing = advance(&mut node, origin, 26, 2);
                let records = node.archive.last_record().unwrap();
                let mut stop = || {
                    let result = node.follow([]);
                    if matches!(result, Err(Failure::DiskShortage { .. })) {
                        // The checked conflict stops advancement and closes
                        // ordinary reads at once; only the Stop record waits.
                        assert!(matches!(
                            node.conflict(),
                            Some(Conflict::SuperiorHistory { candidate, .. })
                                if candidate == competing
                        ));
                        assert!(matches!(
                            node.read(Select::Head),
                            Err(Failure::Conflict(Conflict::SuperiorHistory { candidate, .. }))
                                if candidate == competing
                        ));
                        assert_eq!(node.archive.last_record().unwrap(), records);
                        assert_eq!(parent_id(&node), selected);
                    }
                    result
                };
                assert!(matches!(
                    check_disk_retry("chain", delta, &mut stop),
                    Err(Failure::Conflict(Conflict::SuperiorHistory { candidate, .. }))
                        if candidate == competing
                ));
                assert_eq!(node.archive.last_record().unwrap(), records + 1);
                assert_eq!(parent_id(&node), selected);
            },
        );
    }
}

#[cfg(unix)]
#[test]
fn running_verdict_disk_shortage_keeps_the_batch_and_reselection_retryable() {
    use super::super::archive::with_disk_sample;

    let _work = crate::work::test_work();
    let table = ParameterTable::private_tiny();
    for (delta, refuse_head) in [(-1, false), (0, false), (1, false), (0, true)] {
        with_disk_sample(
            |_, bytes| Ok(u128::from(bytes)),
            || {
                let dir = Temp::new();
                let FundedFiling {
                    mut node,
                    parent,
                    master,
                    payout,
                    grant,
                    trained,
                    ..
                } = funded_filing(&dir, &table);
                let target =
                    score_block(&node, parent, &trained, &master, payout, Some(grant), true);
                let (_, proof) = item_evidence(&node, parent, &target);
                node.mode = Check::MissFirst;
                let disputed = node.stage(target).unwrap();
                node.follow([]).unwrap();
                assert_eq!(parent_id(&node), disputed);

                if refuse_head {
                    let verdict_reserved = std::cell::Cell::new(false);
                    let result = with_disk_sample(
                        move |path, bytes| {
                            assert!(path.ends_with("chain"));
                            Ok(u128::from(bytes) - u128::from(verdict_reserved.replace(true)))
                        },
                        || node.dispute([7; 32], &proof),
                    );
                    assert!(matches!(
                        result,
                        Err(Failure::DiskShortage {
                            required: SEALED_HEAD_BYTES,
                            available: SEALED_HEAD_BYTES_SHORT,
                        })
                    ));
                    assert!(node.verdict(disputed, 0).unwrap().upheld);
                    assert!(matches!(node.read(Select::Head), Err(Failure::WrongBranch)));
                    assert!(node.dispute([7; 32], &proof).unwrap());
                } else {
                    let batch = [([7; 32], proof.as_slice()), ([8; 32], proof.as_slice())];
                    let result = disk_boundary("chain", delta, || node.follow(batch));
                    if delta < 0 {
                        assert!(matches!(result, Err(Failure::DiskShortage { .. })));
                    } else {
                        assert_eq!(result.unwrap().detach, [disputed]);
                    }
                    assert!(node.verdict(disputed, 0).unwrap().upheld);
                    assert!(node.follow(batch).unwrap().detach.is_empty());
                }
                assert_eq!(node.read(Select::Head).unwrap().at().block_id, parent);
            },
        );
    }
}

#[cfg(unix)]
#[test]
fn chain_and_exam_reservations_follow_successful_entry_measurement() {
    use super::super::{
        archive::with_disk_sample,
        capacity::{Source, preflight_local},
    };

    struct Headroom;
    impl Source for Headroom {
        fn disk(&self, _: &Path) -> Option<u128> {
            Some(u128::MAX)
        }

        fn memory(&self) -> Option<u128> {
            Some(u128::MAX)
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Reading {
        Bytes(i64),
        Errno(i32),
    }

    let table = ParameterTable::private_tiny();
    let bundle = genesis(&table);
    for stage in ["chain", "exam"] {
        for reading in [
            Reading::Bytes(-1),
            Reading::Bytes(0),
            Reading::Bytes(1),
            Reading::Errno(5),
            Reading::Errno(13),
            Reading::Errno(23),
            Reading::Errno(24),
        ] {
            let case = Temp::new();
            std::fs::create_dir(&case.0).unwrap();
            // Without a catalog source the bootstrap plan leaves the genesis
            // catalog unmeasured (Unknown); it must still show no shortage.
            let report = preflight_local(&case.0, &bundle.genesis, &table, &Headroom).unwrap();
            assert_ne!(report.fit(), capacity::Fit::Short);
            let required = std::rc::Rc::new(std::cell::Cell::new(None));
            let sampled = required.clone();
            let result = with_disk_sample(
                move |path, bytes| {
                    if path.ends_with(stage) && sampled.get().is_none() {
                        sampled.set(Some(bytes));
                        match reading {
                            Reading::Bytes(delta) => {
                                Ok(u128::from(bytes.checked_add_signed(delta).unwrap()))
                            }
                            Reading::Errno(errno) => {
                                Err(std::io::Error::from_raw_os_error(errno).into())
                            }
                        }
                    } else {
                        nacre_store::disk_preflight(path)
                    }
                },
                || Coordinator::fixture(&case.0, &bundle.genesis, &table, CatalogFixture, vec![]),
            );
            let bytes = u128::from(
                required
                    .get()
                    .expect("selected reservation must be sampled"),
            );
            let identity = case.0.join("chain/00000000000000000000.nbe").exists();
            let marker = case.0.join("exam/length.v1").exists();
            let admitted = matches!(reading, Reading::Bytes(0 | 1));
            assert_eq!(identity, admitted || stage == "exam", "{stage} {reading:?}");
            assert_eq!(marker, admitted, "{stage} {reading:?}");
            match reading {
                Reading::Bytes(-1) => {
                    let failure = result.err().expect("required bytes minus one must fail");
                    let shortage = match failure {
                        Failure::Io(error) => error.downcast::<Failure>().unwrap(),
                        other => other,
                    };
                    assert!(matches!(
                        shortage, Failure::DiskShortage {required, available}
                            if required == bytes && available == bytes - 1
                    ));
                }
                Reading::Errno(errno) => assert!(matches!(
                    result, Err(Failure::Io(error)) if error.raw_os_error() == Some(errno)
                )),
                Reading::Bytes(_) => drop(result.unwrap()),
            }
            println!("{stage} {reading:?}: required={bytes} identity={identity} exam={marker}");
        }
    }
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug)]
enum VolumeReading {
    Missing,
    Denied,
    Bytes(u128),
}

#[cfg(unix)]
impl VolumeReading {
    fn sample(self) -> nacre_store::Result<Option<u128>> {
        match self {
            Self::Missing => Ok(None),
            Self::Denied => Err(std::io::Error::from_raw_os_error(13).into()),
            Self::Bytes(value) => Ok(Some(value)),
        }
    }

    fn check<T>(self, path: &str, required: u64, result: Result<T>) -> Option<T> {
        match (self, result) {
            (Self::Missing, Err(Failure::CapacityPending(report))) => {
                assert_eq!(report.fit(), capacity::Fit::Unknown);
                let [volume] = report.filesystems.as_slice() else {
                    panic!("expected one destination");
                };
                assert!(volume.path.ends_with(path));
                assert_eq!(volume.required, u128::from(required));
                assert_eq!(volume.available, None);
            }
            (Self::Denied, Err(Failure::Io(error))) => {
                assert_eq!(error.raw_os_error(), Some(13));
            }
            (
                Self::Bytes(value),
                Err(Failure::DiskShortage {
                    required: need,
                    available,
                }),
            ) => {
                assert_eq!(need, u128::from(required));
                assert_eq!(available, value);
                assert!(value < need);
            }
            (Self::Bytes(value), Ok(result)) if value >= u128::from(required) => {
                println!("{path} required {required}, {self:?}: accepted");
                return Some(result);
            }
            (_, result) => panic!("{path} required {required}, {self:?}: {:?}", result.err()),
        }
        println!("{path} required {required}, {self:?}: refused");
        None
    }
}

/// The commit inventory names every committed record. A test that
/// rolls the journal back by removing records restores the inventory files
/// captured with the original records and drops pending inventory names.
#[cfg(unix)]
fn inventory_snapshot(dir: &Path) -> BTreeMap<&'static str, Option<Vec<u8>>> {
    [
        "commit-index",
        "committed-end",
        "commit-index-pending",
        "committed-end-pending",
        "committed-end-previous",
        "pending",
    ]
    .into_iter()
    .map(|name| (name, std::fs::read(dir.join("chain").join(name)).ok()))
    .collect()
}

#[cfg(unix)]
fn restore_inventory(dir: &Path, snapshot: &BTreeMap<&'static str, Option<Vec<u8>>>) {
    for (name, bytes) in snapshot {
        let path = dir.join("chain").join(name);
        match bytes {
            Some(bytes) => std::fs::write(path, bytes).unwrap(),
            None => match std::fs::remove_file(path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                result => result.unwrap(),
            },
        }
    }
}

#[cfg(unix)]
fn journal_files(dir: &Temp) -> BTreeSet<PathBuf> {
    std::fs::read_dir(dir.0.join("chain"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "nbe"))
        .collect()
}

// A Head record is 73 content bytes plus its 32-byte seal. The
// disk-sample tests that use these constants are Unix only.
#[cfg(unix)]
const SEALED_HEAD_BYTES: u128 = 73 + 32;
#[cfg(unix)]
const SEALED_HEAD_BYTES_SHORT: u128 = SEALED_HEAD_BYTES - 1;

#[cfg(unix)]
fn volume_rows(required: u64) -> impl Iterator<Item = VolumeReading> {
    let chain = u128::from(required) == SEALED_HEAD_BYTES;
    let required = u128::from(required);
    [
        VolumeReading::Missing,
        VolumeReading::Denied,
        VolumeReading::Bytes(required - 1 - u128::from(chain)),
        VolumeReading::Bytes(required - u128::from(chain)),
        VolumeReading::Bytes(required + 1 - u128::from(chain)),
    ]
    .into_iter()
    .chain(chain.then_some(VolumeReading::Bytes(required + 1)))
}

#[cfg(unix)]
#[test]
fn live_chain_and_registration_writes_measure_their_own_destination() {
    use super::super::archive::{REGISTRATION_DIR, with_disk_reading, with_disk_sample};
    let _work = crate::work::test_work();
    let table = ParameterTable::private_tiny();
    for (destination, required) in [(REGISTRATION_DIR, 72), ("chain", SEALED_HEAD_BYTES as u64)] {
        for reading in volume_rows(required) {
            let dir = Temp::new();
            let forward = destination == REGISTRATION_DIR;
            let (mut node, first, registered) = with_disk_sample(
                move |path, bytes| {
                    Ok(if forward && path.ends_with("chain") {
                        64 << 20
                    } else {
                        u128::from(bytes)
                    })
                },
                || {
                    let mut node = node(&dir, &table);
                    let input = ordinary(&node, parent_id(&node), 1, &[]).unwrap();
                    let first = node.stage(input).unwrap();
                    node.follow([]).unwrap();
                    let model = node
                        .env
                        .store
                        .read_manifest(node.tip().release.point.model)
                        .unwrap();
                    let (registered, _) = register(
                        &mut node,
                        first,
                        &key(),
                        &model_edit(&model, 0, 1.0, false),
                        None,
                    );
                    (node, first, registered)
                },
            );
            let index = node.archive.registration_path(registered);
            let before = journal_files(&dir);
            let result = with_disk_reading(
                move |path, bytes| {
                    if path.ends_with(destination) {
                        assert_eq!(bytes, required);
                        reading.sample()
                    } else if path.ends_with(REGISTRATION_DIR) {
                        assert_eq!(bytes, 72);
                        Ok(Some(64 << 20))
                    } else {
                        Ok(Some(u128::from(bytes)))
                    }
                },
                || node.follow([]),
            );
            if reading.check(destination, required, result).is_none() {
                assert_eq!(parent_id(&node), first);
                assert_eq!(index.is_file(), !forward);
                assert_eq!(journal_files(&dir), before);
                with_disk_sample(|_, bytes| Ok(u128::from(bytes)), || node.follow([])).unwrap();
            }
            assert_eq!(parent_id(&node), registered);
            assert_eq!(std::fs::metadata(index).unwrap().len(), 72);
            assert_eq!(journal_files(&dir).len(), before.len() + 1);
        }
    }
}

#[cfg(unix)]
#[test]
fn recovery_chain_and_registration_writes_measure_their_own_destination() {
    use super::super::archive::{REGISTRATION_DIR, with_disk_reading, with_disk_sample};
    let _work = crate::work::test_work();
    let table = ParameterTable::private_tiny();
    let dir = Temp::new();
    let FundedFiling {
        mut node,
        parent,
        master,
        payout,
        grant,
        trained,
        ..
    } = funded_filing(&dir, &table);
    let target = score_block(&node, parent, &trained, &master, payout, Some(grant), true);
    let header = BlockHeader::decode_exact(&target.header).unwrap();
    node.mode = Check::MissFirst;
    let disputed = node.stage(target).unwrap();
    node.follow([]).unwrap();
    assert_eq!(parent_id(&node), disputed);
    let id: String = header
        .id()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let sample = dir.0.join(format!("chain/{id}.sample"));
    std::fs::remove_file(sample).unwrap();

    let model = node
        .env
        .store
        .read_manifest(node.tip().release.point.model)
        .unwrap();
    // Fork inside the enrollment window and extend the fallback past the
    // parent of the disputed block. Its index is first needed by recovery.
    let fork = node.prefix(parent).unwrap().id_at(145).unwrap();
    let (enrolled, _) = register(
        &mut node,
        fork,
        &master,
        &model_edit(&model, 0, 2.0, false),
        None,
    );
    assert_eq!(node.nodes[&enrolled].state.registered.len(), 1);
    let index = node.archive.registration_path(enrolled);
    let mut fallback = enrolled;
    for _ in 147..=163 {
        fallback = next(&mut node, fallback, payout, &[]);
    }
    drop(node);
    let before = journal_files(&dir);
    let inventory = inventory_snapshot(&dir.0);
    let genesis = genesis(&table);
    let reopen = || Coordinator::fixture(&dir.0, &genesis.genesis, &table, CatalogFixture, vec![]);
    for (destination, required) in [(REGISTRATION_DIR, 72), ("chain", SEALED_HEAD_BYTES as u64)] {
        for reading in volume_rows(required) {
            let forward = destination == REGISTRATION_DIR;
            let result = with_disk_reading(
                move |path, bytes| {
                    if (path.ends_with(REGISTRATION_DIR) && forward)
                        || (path.ends_with("chain")
                            && !forward
                            && u128::from(bytes) == SEALED_HEAD_BYTES)
                    {
                        assert!(path.ends_with(destination));
                        assert_eq!(bytes, required);
                        reading.sample()
                    } else if (forward && path.ends_with("chain"))
                        || (!forward && path.ends_with(REGISTRATION_DIR))
                    {
                        Ok(Some(64 << 20))
                    } else {
                        Ok(Some(u128::from(bytes)))
                    }
                },
                reopen,
            );
            let recovered = reading
                .check(destination, required, result)
                .unwrap_or_else(|| {
                    assert_eq!(index.is_file(), !forward);
                    assert_eq!(journal_files(&dir).len(), before.len() + 1);
                    with_disk_sample(|_, bytes| Ok(u128::from(bytes)), reopen).unwrap()
                });
            assert_eq!(parent_id(&recovered), fallback);
            assert_eq!(std::fs::metadata(&index).unwrap().len(), 72);
            assert_eq!(journal_files(&dir).len(), before.len() + 2);
            drop(recovered);
            std::fs::remove_file(&index).unwrap();
            for entry in journal_files(&dir).difference(&before) {
                std::fs::remove_file(entry).unwrap();
            }
            restore_inventory(&dir.0, &inventory);
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn live_head_retries_after_descriptor_shortage() {
    use crate::node::descriptor_tests::{at, check, child};
    use nacre_host::sampled_descriptors;
    let name = concat!(
        module_path!(),
        "::live_head_retries_after_descriptor_shortage"
    );
    if !child(name.strip_prefix("nacre_order::").unwrap()) {
        return;
    }
    let _work = crate::work::test_work();
    let table = ParameterTable::private_tiny();
    let limit = sampled_descriptors(2);
    for free in 0..=limit + 1 {
        let dir = Temp::new();
        let mut node = node(&dir, &table);
        let origin = parent_id(&node);
        let input = ordinary(&node, origin, 1, &[]).unwrap();
        let selected = node.stage(input).unwrap();
        let before = journal_files(&dir);
        let result = at("recovery head", free, || node.follow([]));
        if check("live head", free, limit, result).is_none() {
            assert_eq!(parent_id(&node), origin);
            assert_eq!(journal_files(&dir), before);
            node.follow([]).unwrap();
        }
        assert_eq!(parent_id(&node), selected);
        assert_eq!(journal_files(&dir).len(), before.len() + 1);
        drop(node);
        assert_eq!(parent_id(&self::node(&dir, &table)), selected);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn uncertain_publication_sync_retries_the_existing_record() {
    use super::super::archive::with_disk_reading;
    use crate::node::descriptor_tests::fail_sync;
    let _work = crate::work::test_work();
    let table = ParameterTable::private_tiny();
    for complete in [false, true] {
        let dir = Temp::new();
        let mut node = node(&dir, &table);
        let origin = parent_id(&node);
        let input = ordinary(&node, origin, 1, &[]).unwrap();
        let header = BlockHeader::decode_exact(&input.header).unwrap();
        let result = fail_sync("scoring plan", 5, complete, || {
            node.archive.begin_check(&header)
        });
        assert!(matches!(result, Err(Failure::Io(error)) if error.raw_os_error() == Some(5)));
        with_disk_reading(|_, _| Ok(None), || node.archive.begin_check(&header)).unwrap();
        let plan = items::CheckPlan::All;
        let result = fail_sync("scoring plan", 5, complete, || {
            node.archive.write_plan(&header, &plan)
        });
        assert!(matches!(result, Err(Failure::Io(error)) if error.raw_os_error() == Some(5)));
        with_disk_reading(|_, _| Ok(None), || node.archive.write_plan(&header, &plan)).unwrap();

        let before = journal_files(&dir);
        let result = fail_sync("journal", 5, complete, || {
            node.retain_sibling(input.clone())
        });
        assert!(matches!(result, Err(Failure::Io(error)) if error.raw_os_error() == Some(5)));
        let sibling = journal_files(&dir);
        assert_eq!(sibling.len(), before.len() + 1);
        assert!(matches!(node.stage(input.clone()), Err(Failure::Pending)));
        let selected = node.retain_sibling(input.clone()).unwrap();
        assert_eq!(journal_files(&dir), sibling);
        let result = fail_sync("journal", 5, complete, || node.stage(input.clone()));
        assert!(matches!(result, Err(Failure::Io(error)) if error.raw_os_error() == Some(5)));
        let block = journal_files(&dir);
        assert_eq!(block.len(), sibling.len() + 1);
        assert_eq!(node.stage(input).unwrap(), selected);
        assert_eq!(journal_files(&dir), block);
        let before = journal_files(&dir);

        let result = fail_sync("journal", 5, complete, || node.follow([]));
        assert!(matches!(result, Err(Failure::Io(error)) if error.raw_os_error() == Some(5)));
        let written = journal_files(&dir);
        assert_eq!(written.len(), before.len() + 1);
        assert_eq!(parent_id(&node), origin);
        with_disk_reading(
            |path, bytes| {
                panic!(
                    "retry unexpectedly sampled {} for {bytes} bytes",
                    path.display()
                )
            },
            || node.follow([]),
        )
        .unwrap();
        assert_eq!(journal_files(&dir), written);
        assert_eq!(parent_id(&node), selected);

        let model = node
            .env
            .store
            .read_manifest(node.tip().release.point.model)
            .unwrap();
        let (registered, _) = register(
            &mut node,
            selected,
            &key(),
            &model_edit(&model, 0, 1.0, false),
            None,
        );
        let index = node.archive.registration_path(registered);
        let prior = journal_files(&dir);
        let result = fail_sync("registration", 5, complete, || node.follow([]));
        assert!(matches!(result, Err(Failure::Io(error)) if error.raw_os_error() == Some(5)));
        assert_eq!(parent_id(&node), selected);
        assert_eq!(journal_files(&dir), prior);
        let bytes = std::fs::read(&index).unwrap();
        with_disk_reading(
            |path, bytes| {
                assert!(!path.ends_with("registrations-v1"));
                Ok(Some(u128::from(bytes)))
            },
            || node.follow([]),
        )
        .unwrap();
        assert_eq!(parent_id(&node), registered);
        assert_eq!(std::fs::read(index).unwrap(), bytes);
        assert_eq!(journal_files(&dir).len(), prior.len() + 1);
        drop(node);
        assert_eq!(parent_id(&self::node(&dir, &table)), registered);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn uncertain_verdict_sync_can_retry_the_same_proof() {
    use crate::node::descriptor_tests::fail_sync;
    let _work = crate::work::test_work();
    let table = ParameterTable::private_tiny();
    let dir = Temp::new();
    let FundedFiling {
        mut node,
        parent,
        master,
        payout,
        grant,
        trained,
        ..
    } = funded_filing(&dir, &table);
    let target = score_block(&node, parent, &trained, &master, payout, Some(grant), true);
    let (_, proof) = item_evidence(&node, parent, &target);
    node.mode = Check::MissFirst;
    let disputed = node.stage(target).unwrap();
    node.follow([]).unwrap();
    assert_eq!(parent_id(&node), disputed);
    let committed_end = dir.0.join("chain/committed-end");
    let before = std::fs::read(&committed_end).unwrap();
    let unused = node.dispute_usage([7; 32], disputed).unwrap();

    let result = fail_sync("journal", 28, true, || node.dispute([7; 32], &proof));
    assert!(matches!(result, Err(Failure::Io(error)) if error.raw_os_error() == Some(28)));
    let pending = node.verdict(disputed, 0).unwrap();
    assert!(pending.upheld);
    assert_eq!(pending.proof, proof);
    assert!(node.excluded(disputed));
    assert_eq!(parent_id(&node), parent);
    assert_eq!(std::fs::read(&committed_end).unwrap(), before);
    // The scoring was charged once, before the failed write.
    let charged = node.dispute_usage([7; 32], disputed).unwrap();
    assert!(charged.peer > unused.peer && charged.target > unused.target);

    // The retry writes the recorded verdict without scoring or charging again.
    assert!(node.dispute([7; 32], &proof).unwrap());
    assert_eq!(node.dispute_usage([7; 32], disputed).unwrap(), charged);
    assert_eq!(parent_id(&node), parent);
    drop(node);

    let mut reopened = self::node(&dir, &table);
    let restored = reopened.verdict(disputed, 0).unwrap();
    assert!(restored.upheld);
    assert_eq!(restored.proof, proof);
    assert_eq!(parent_id(&reopened), parent);
    let reopened_usage = reopened.dispute_usage([7; 32], disputed).unwrap();
    assert!(reopened.dispute([7; 32], &proof).unwrap());
    assert_eq!(
        reopened.dispute_usage([7; 32], disputed).unwrap(),
        reopened_usage
    );

    let (mut committed, _) =
        Archive::inspect(&dir.0, &reopened.published_order, Some(u128::MAX)).unwrap();
    let mut verdict_count = 0;
    while let Some(record) = committed.read_next_with_reads(&mut None).unwrap() {
        if let Record::Proof(verdict) = record {
            assert!(verdict.upheld);
            assert_eq!(verdict.proof, proof);
            verdict_count += 1;
        }
    }
    assert_eq!(verdict_count, 1);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn exam_marker_sync_retries_and_can_publish_more_objects() {
    use super::super::archive::{CatalogArchive, with_disk_reading, with_disk_sample};
    use crate::node::descriptor_tests::fail_sync;
    use nacre_exam::ObjectKind;
    use upgrade::StagingReads;

    let dir = Temp::new();
    std::fs::create_dir(&dir.0).unwrap();
    let first = ObjectKey::from_wire(ObjectKind::Blob, b"first");
    let second = ObjectKey::from_wire(ObjectKind::Blob, b"second");
    let third = ObjectKey::from_wire(ObjectKind::Blob, b"third");
    let source = move |key, _| {
        Ok(Some(if key == first {
            b"first".to_vec()
        } else if key == second {
            b"second".to_vec()
        } else {
            b"third".to_vec()
        }))
    };
    let mut archive = CatalogArchive::new(&dir.0, source, true, false).unwrap();
    archive.finish_recovery();
    let marker_path = dir.0.join("exam/length.v1");
    let objects = dir.0.join("exam/objects.v1");
    let marker = || u64::from_le_bytes(std::fs::read(&marker_path).unwrap().try_into().unwrap());
    with_disk_sample(
        |_, bytes| Ok(u128::from(bytes)),
        || {
            archive
                .stage_copy_metered(first, 5, &mut StagingReads::default())
                .unwrap()
                .unwrap();
            let result = fail_sync("exam marker", 5, false, || archive.sync());
            assert!(matches!(result, Err(Failure::Io(error)) if error.raw_os_error() == Some(5)));
        },
    );
    let first_length = marker();
    assert_eq!(first_length, std::fs::metadata(&objects).unwrap().len());
    with_disk_reading(|_, _| Ok(None), || archive.sync()).unwrap();
    assert_eq!(marker(), first_length);

    with_disk_sample(
        |_, bytes| Ok(u128::from(bytes)),
        || {
            archive
                .stage_copy_metered(second, 6, &mut StagingReads::default())
                .unwrap()
                .unwrap();
            let result = fail_sync("exam marker", 28, true, || archive.sync());
            assert!(matches!(result, Err(Failure::Io(error)) if error.raw_os_error() == Some(28)));
            let second_length = marker();
            archive
                .stage_copy_metered(third, 5, &mut StagingReads::default())
                .unwrap()
                .unwrap();
            assert_eq!(marker(), second_length);
            archive.sync().unwrap();
        },
    );
    assert_eq!(marker(), std::fs::metadata(&objects).unwrap().len());
    assert_eq!(marker(), first_length + 41 + 6 + 41 + 5);
}

/// Lose a model-store file of a closed node. On Windows the store
/// publishes each manifest and chunk through a redo journal `redo-<name>`
/// beside it, and `Store::open` replays that copy (recovery before
/// measurement). Removing both makes the loss the same on every platform.
fn lose_model_file(path: &Path) {
    archive::remove_journal_fixture(path);
}

// Spill tests that had no counterpart in the common line.

#[test]
fn filing_waits_for_field_restore_capacity() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let FundedFiling {
        mut node,
        parent,
        master,
        reporter,
        payout,
        grant,
        trained,
        net,
    } = funded_filing(&dir, &table);
    node.follow([]).unwrap();
    let pin = node.tip();
    let target = score_block(&node, parent, &trained, &master, payout, Some(grant), true);
    let (header, proof) = item_evidence(&node, parent, &target);
    let mut action = vec![55];
    action.extend(&proof);
    let filing = signed_action(net, 163, 0, 500_000, &action, &reporter, true);
    node.retain_sibling(target).unwrap();
    let replacement = payment(&node, parent, payout, &[filing]).unwrap();

    let mut source = node.source.clone();
    let order = node.prefix(parent).unwrap();
    let healthy = node
        .env
        .replay(
            &node.service_branch(&order),
            &node.nodes[&parent].state,
            &replacement,
            &mut source,
            &node.inputs,
            None,
            capacity::MemoryAllowance::new(Some(u128::MAX)),
        )
        .unwrap();
    assert_eq!(healthy.state.receipts[0].outcome, Outcome::Success);
    let manifest = node.env.store.read_manifest(header.model).unwrap();
    let (&digest, &elements) = manifest
        .fields()
        .iter()
        .find(|(digest, _)| node.env.store.chunk_path(**digest).is_file())
        .unwrap();
    let field = node.env.store.chunk_path(digest);
    std::fs::remove_file(&field).unwrap();
    let limit = elements as u128 * 4;
    let before = archive_sizes(&dir.0);

    node.env.capacity_source = fixed_capacity(limit - 1);
    let Err(Failure::CapacityPending(report)) = node.stage(replacement.clone()) else {
        panic!("one byte short must wait for the missing field");
    };
    assert_eq!(
        report.categories[&capacity::Category::CanonicalModel].additional_disk,
        limit
    );
    assert_eq!(report.filesystems[0].shortfall, Some(1));

    struct UnknownModelSpace;
    impl capacity::Source for UnknownModelSpace {
        fn disk(&self, path: &Path) -> Option<u128> {
            (!path.ends_with(".staging")).then_some(u128::MAX)
        }
        fn memory(&self) -> Option<u128> {
            Some(u128::MAX)
        }
    }
    node.env.capacity_source = Arc::new(UnknownModelSpace);
    let Err(Failure::CapacityPending(report)) = node.stage(replacement.clone()) else {
        panic!("unknown space must wait for the missing field");
    };
    assert_eq!(report.fit(), capacity::Fit::Unknown);
    assert_eq!(
        report.categories[&capacity::Category::CanonicalModel].additional_disk,
        limit
    );
    assert!(Arc::ptr_eq(&pin, &node.tip()));
    assert_eq!(archive_sizes(&dir.0), before);

    node.env.capacity_source = fixed_capacity(limit);
    let id = node.stage(replacement).unwrap();
    node.follow([]).unwrap();
    let retried = node.tip();
    assert_eq!(retried.release.block_id, id);
    assert_eq!(retried.release, healthy.state.release);
    assert_eq!(retried.receipts, healthy.state.receipts);
    assert_eq!(
        retried.ledger.ledger().root(),
        healthy.state.ledger.ledger().root()
    );
    assert_eq!(node.nodes[&id].header().unwrap(), healthy.block.header());
    let (target, index, expected) = healthy.verdict.unwrap();
    let verdict = node.verdict(target, index).unwrap();
    assert_eq!(
        (&verdict.proof, verdict.upheld, verdict.local),
        (&expected.proof, expected.upheld, expected.local)
    );
    assert!(field.is_file());

    // This model is reached only by the filing. It never belonged to
    // a candidate in the selection index.
    let version = node.env.store.manifest_path(header.model);
    let original = std::fs::read(&version).unwrap();
    let checkpoint = node.published.pin;
    drop(node);
    lose_model_file(&version);
    lose_model_file(&field);
    let genesis = genesis(&table).genesis;
    let report = capacity::preflight_bootstrap(
        &dir.0,
        &genesis,
        &table,
        fixed_capacity(u128::MAX).as_ref(),
        false,
        None,
    )
    .unwrap();
    assert_eq!(
        report.categories[&capacity::Category::CanonicalModel].additional_disk,
        manifest.stats().encoded_bytes + limit,
    );
    assert!(report.categories[&capacity::Category::ItemChecks].additional_memory > 0);
    let required = report
        .filesystems
        .iter()
        .map(|fs| fs.required)
        .sum::<u128>();
    let unit = capacity::Source::filesystem(&capacity::Host, &dir.0)
        .unwrap()
        .allocation_unit
        .unwrap()
        .get() as u128;
    let reopen = |disk| {
        Coordinator::fixture_with_access(
            &dir.0,
            &genesis,
            &table,
            CatalogFixture,
            vec![],
            ArchiveAccess::Measured(Check::Sample, fixed_capacity(disk)),
        )
    };
    let before = archive_sizes(&dir.0);
    assert!(matches!(
        reopen(required - unit),
        Err(Failure::CapacityPending(_))
    ));
    assert_eq!(archive_sizes(&dir.0), before);
    let reopened = reopen(required).unwrap();
    assert_eq!(std::fs::read(version).unwrap(), original);
    assert!(field.is_file());
    assert_eq!(reopened.tip().release, retried.release);
    assert_eq!(reopened.tip().ledger.state(), retried.ledger.state());
    assert_eq!(reopened.tip().receipts, retried.receipts);
    assert_eq!(reopened.published.pin, checkpoint);
    assert!(reopened.verdict(target, index).unwrap().upheld);
}

#[test]
fn known_panel_dispute_waits_for_memory_before_scoring() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let (mut node, input, _) = backed_candidate(&dir, &table);
    let id = node.stage(input).unwrap();
    let proof = node.nodes[&id]
        .panel
        .as_ref()
        .unwrap()
        .proof(id, 0)
        .unwrap();
    node.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(0),
        disk: Some(u128::MAX),
    });
    let before = archive_sizes(&dir.0);
    assert!(matches!(
        node.dispute([7; 32], &proof),
        Err(Failure::CapacityPending(_))
    ));
    assert!(node.verdict(id, 0).is_none());
    assert_eq!(archive_sizes(&dir.0), before);
    node.env.capacity_source = fixed_capacity(u128::MAX);
    assert!(!node.dispute([7; 32], &proof).unwrap());
    assert!(!node.verdict(id, 0).unwrap().upheld);
}

#[test]
fn snapshot_preview_applies_the_filing_before_selecting_a_winner() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let FundedFiling {
        mut node,
        parent,
        master,
        reporter,
        payout,
        grant,
        trained,
        net,
    } = funded_filing(&dir, &table);
    node.follow([]).unwrap();

    let target = score_block(&node, parent, &trained, &master, payout, Some(grant), true);
    let (header, proof) = item_evidence(&node, parent, &target);
    node.mode = Check::MissFirst;
    let bad = node.stage(target).unwrap();
    assert_eq!(bad, header.id());
    let better = next(&mut node, bad, payout, &[]);
    assert_eq!((node.ranked.last().unwrap().1).0, better);

    let mut action = vec![55];
    action.extend(&proof);
    let tx = signed_action(net, 163, 0, 500_000, &action, &reporter, true);
    let replacement = payment(&node, parent, payout, &[tx]).unwrap();
    let id = BlockHeader::decode_exact(&replacement.header).unwrap().id();
    let before = archive_sizes(&dir.0);
    let preview = node
        .plan_snapshot_capacity(0, 0, std::slice::from_ref(&replacement), Some((id, 163)))
        .unwrap();
    assert_eq!(archive_sizes(&dir.0), before);
    assert!(!node.excluded.contains(&bad));
    let state = preview.target.unwrap().state;
    let expected = (
        state.release,
        state.ledger.state().clone(),
        state.receipts.clone(),
    );
    drop(preview.store);

    node.stage(replacement).unwrap();
    let change = node.follow([]).unwrap();
    assert_eq!(change.attach, [id]);
    assert!(node.excluded.contains(&better));
    let tip = node.tip();
    assert_eq!(
        (
            tip.release,
            tip.ledger.state().clone(),
            tip.receipts.clone()
        ),
        expected
    );
}

#[test]
fn lost_filing_target_blocks_head_after_staging() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let FundedFiling {
        mut node,
        parent,
        master,
        reporter,
        payout,
        grant,
        trained,
        net,
    } = funded_filing(&dir, &table);
    node.follow([]).unwrap();
    let pin = node.tip();
    let target = score_block(&node, parent, &trained, &master, payout, Some(grant), true);
    let (header, proof) = item_evidence(&node, parent, &target);
    let mut action = vec![55];
    action.extend(&proof);
    let filing = signed_action(net, 163, 0, 500_000, &action, &reporter, true);
    node.retain_sibling(target).unwrap();
    let replacement = payment(&node, parent, payout, &[filing]).unwrap();
    let path = super::spill::input_path(&dir, &node, header.id());
    let exact = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(
        node.stage(replacement.clone()),
        Err(Failure::Pending)
    ));
    std::fs::write(&path, &exact).unwrap();
    let replacement = node.stage(replacement).unwrap();

    std::fs::remove_file(&path).unwrap();
    assert!(matches!(node.follow([]), Err(Failure::Pending)));
    assert!(Arc::ptr_eq(&node.tip(), &pin));
    std::fs::write(path, exact).unwrap();
    assert_eq!(node.follow([]).unwrap().attach, [replacement]);
    drop(node);
    let cold = tiny_genesis::node(&dir, &table);
    assert_eq!(cold.tip().release.block_id, replacement);
    assert_eq!(cold.tip().receipts[0].outcome, Outcome::Success);
}

#[test]
fn excluded_tip_is_unavailable_during_detach_recovery() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let FundedFiling {
        mut node,
        parent,
        master,
        payout,
        grant,
        trained,
        ..
    } = funded_filing(&dir, &table);
    let bad = score_block(&node, parent, &trained, &master, payout, Some(grant), true);
    let (_, proof) = item_evidence(&node, parent, &bad);
    node.mode = Check::MissFirst;
    let bad = node.stage(bad).unwrap();
    let child = next(&mut node, bad, payout, &[]);
    node.follow([]).unwrap();
    let old = node.tip();
    let old_model = node.model().unwrap();
    let old_pin = node.checkpoint();
    let path = super::spill::input_path(&dir, &node, child);
    let exact = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();

    assert!(matches!(
        node.follow([([7; 32], proof.as_slice())]),
        Err(Failure::Pending)
    ));
    assert!(node.verdict(bad, 0).unwrap().upheld);
    assert!(node.excluded.contains(&child));
    assert_eq!(node.tip().release.block_id, parent);
    assert!(matches!(node.running(), Err(Failure::Pending)));
    assert!(matches!(node.model(), Err(Failure::Pending)));
    assert!(matches!(node.budget_status(None), Err(Failure::Pending)));
    assert_eq!(old.release.block_id, child);
    assert_eq!(old_model.release(), &old.release);
    assert_eq!(node.checkpoint(), old_pin);

    std::fs::write(path, exact).unwrap();
    node.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(0),
        disk: Some(u128::MAX),
    });
    assert!(matches!(node.follow([]), Err(Failure::CapacityPending(_))));
    assert!(matches!(node.budget_status(None), Err(Failure::Pending)));
    assert!(matches!(node.model(), Err(Failure::Pending)));
    assert_eq!(node.tip().release.block_id, parent);
    node.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(u128::MAX),
        disk: Some(u128::MAX),
    });
    assert_eq!(node.follow([]).unwrap().detach, [child, bad]);
    assert_eq!(node.tip().release.block_id, parent);
    assert_eq!(node.model().unwrap().release(), &node.tip().release);
    drop(node);
    let recovered = tiny_genesis::node(&dir, &table);
    assert_eq!(recovered.tip().release.block_id, parent);
    assert!(recovered.verdict(bad, 0).unwrap().upheld);
}

#[test]
fn audit_persists_a_verdict_before_budgeting_the_next_winner() {
    struct DiskAfterVerdict(PathBuf);
    impl capacity::Source for DiskAfterVerdict {
        fn disk(&self, _: &Path) -> Option<u128> {
            Some(if self.0.exists() { 0 } else { u128::MAX })
        }
        fn memory(&self) -> Option<u128> {
            Some(u128::MAX)
        }
    }

    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let FundedFiling {
        mut node,
        parent,
        master,
        payout,
        grant,
        trained,
        ..
    } = funded_filing(&dir, &table);
    let selected = next(&mut node, parent, payout, &[]);
    node.follow([]).unwrap();
    let pinned = node.tip();
    let alternate = next(&mut node, selected, payout, &[]);

    let input = score_block(&node, parent, &trained, &master, payout, Some(grant), true);
    let header = BlockHeader::decode_exact(&input.header).unwrap();
    let (_, proof) = item_evidence(&node, parent, &input);
    node.mode = Check::MissFirst;
    let bad = node.stage(input).unwrap();
    let child = next(&mut node, bad, payout, &[]);
    let winner = next(&mut node, child, payout, &[]);
    let hex: String = header.id().iter().map(|b| format!("{b:02x}")).collect();
    std::fs::remove_file(dir.0.join(format!("chain/{hex}.sample"))).unwrap();
    let number = node.inputs.record(&winner).unwrap().number + 1;
    let verdict_slot = dir.0.join(format!("chain/{number:020}.nbe"));
    node.env.capacity_source = Arc::new(DiskAfterVerdict(verdict_slot.clone()));

    assert!(matches!(node.follow([]), Err(Failure::CapacityPending(_))));
    let verdict = node.verdict(bad, 0).unwrap();
    assert_eq!(verdict.proof, proof);
    assert!(verdict.upheld);
    assert!(verdict_slot.is_file());
    assert!(Arc::ptr_eq(&node.tip(), &pinned));
    assert!(node.excluded.contains(&winner));

    node.env.capacity_source = fixed_capacity(u128::MAX);
    assert_eq!(node.follow([]).unwrap().attach, [alternate]);
    assert_eq!(node.tip().release.block_id, alternate);
    assert!(node.follow([]).unwrap().attach.is_empty());
}

#[test]
fn scored_duplicate_and_detach_budget_their_live_buffers() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let (mut node, input, _) = backed_candidate(&dir, &table);
    let parent = BlockHeader::decode_exact(&input.header).unwrap().parent;
    let id = node.stage(input.clone()).unwrap();

    // Measure allocated Vec buffers from an actual load, independent of the
    // preflight planner. Duplicate staging should need only streaming scratch.
    let copy = node.retained_input(id).unwrap();
    let body_bytes = copy.body.capacity() as u128;
    assert!(body_bytes > 32_000);
    assert!(copy.payloads.values().any(|raw| raw.capacity() > 0));
    drop(copy);
    let (result, usage) =
        input_allocations::measure_heap(|| node.snapshot_capacity(0, std::slice::from_ref(&input)));
    let report = result.unwrap();
    assert_eq!(
        usage.input_peak, 0,
        "known lookback must stream its journal checks"
    );
    assert!(report.additional_memory >= usage.work_peak);
    node.follow([]).unwrap();
    // The duplicate also refreshes the model pins. Unix needs no
    // workspace for unchanged files; Windows re-verifies every pinned model.
    let refresh = node.pin_refresh_memory().unwrap();
    node.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(body_bytes - 1 + refresh),
        disk: Some(u128::MAX),
    });
    assert_eq!(node.stage(input).unwrap(), id);
    let pinned = node.tip();
    let expected = node.nodes[&parent].state.clone();

    assert!(matches!(
        node.switch(parent, None),
        Err(Failure::CapacityPending(_))
    ));
    assert!(Arc::ptr_eq(&node.tip(), &pinned));
    node.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(u128::MAX),
        disk: Some(u128::MAX),
    });
    assert_eq!(node.switch(parent, None).unwrap().detach, [id]);
    assert_eq!(node.tip().release, expected.release);
    assert_eq!(node.tip().ledger.state(), expected.ledger.state());
    assert_eq!(node.tip().chainwork, expected.chainwork);
}

#[test]
fn cold_capacity_rechecks_fields_under_an_existing_scored_manifest() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let (mut original, input, _) = backed_candidate(&dir, &table);
    let scored = original.stage(input).unwrap();
    original.follow([]).unwrap();
    let pinned = original.tip();
    let manifest = original
        .env
        .store
        .read_manifest(pinned.release.point.model)
        .unwrap();
    let (&digest, &elements) = manifest
        .fields()
        .iter()
        .find(|(digest, elements)| **digest != nacre_store::zero_hash(**elements).unwrap())
        .unwrap();
    let path = original.env.store.chunk_path(digest);
    assert!(
        original
            .env
            .store
            .manifest_path(manifest.model_hash())
            .is_file()
    );
    let genesis = genesis(&table).genesis;
    let genesis_manifest = original
        .env
        .store
        .read_manifest(genesis.zero_model)
        .unwrap();
    let genesis_path = original.env.store.manifest_path(genesis.zero_model);
    assert_ne!(manifest.model_hash(), genesis.zero_model);
    let pin = original.published.pin;
    drop(original);
    lose_model_file(&genesis_path);
    let measure = |disk| {
        capacity::preflight_bootstrap(
            &dir.0,
            &genesis,
            &table,
            fixed_capacity(disk).as_ref(),
            false,
            None,
        )
        .unwrap()
    };
    let report = measure(u128::MAX);
    assert_eq!(
        report.categories[&capacity::Category::CanonicalModel].additional_disk,
        genesis_manifest.stats().encoded_bytes,
    );
    let required = report
        .filesystems
        .iter()
        .map(|fs| fs.required)
        .sum::<u128>();
    let unit = capacity::Source::filesystem(&capacity::Host, &dir.0)
        .unwrap()
        .allocation_unit
        .unwrap()
        .get() as u128;
    let reopen = |disk| {
        Coordinator::fixture_with_access(
            &dir.0,
            &genesis,
            &table,
            CatalogFixture,
            vec![],
            ArchiveAccess::Measured(Check::Sample, fixed_capacity(disk)),
        )
    };
    assert!(matches!(
        reopen(required - unit),
        Err(Failure::CapacityPending(_))
    ));
    assert!(!genesis_path.exists());
    let restored = reopen(required).unwrap();
    assert_eq!(restored.tip().release, pinned.release);
    assert_eq!(restored.tip().ledger.state(), pinned.ledger.state());
    assert_eq!(restored.tip().receipts, pinned.receipts);
    assert_eq!(restored.published.pin, pin);
    assert!(genesis_path.is_file());
    drop(restored);
    lose_model_file(&path);

    let report = measure(u128::MAX);
    assert_eq!(
        report.categories[&capacity::Category::CanonicalModel].additional_disk,
        elements as u128 * 4
    );
    let required = report
        .filesystems
        .iter()
        .map(|fs| fs.required)
        .sum::<u128>();
    let before = archive_sizes(&dir.0);
    assert!(matches!(
        reopen(required - unit),
        Err(Failure::CapacityPending(_))
    ));
    assert_eq!(archive_sizes(&dir.0), before);
    let restored = reopen(required).unwrap();
    assert_eq!(restored.tip().release.block_id, scored);
    assert_eq!(restored.tip().ledger.state(), pinned.ledger.state());
    assert_eq!(restored.tip().receipts, pinned.receipts);
    assert_eq!(restored.published.pin, pin);
    assert!(path.is_file());
    let manifest_path = restored.env.store.manifest_path(manifest.model_hash());
    let encoded = std::fs::read(&manifest_path).unwrap();
    drop(restored);

    lose_model_file(&manifest_path);
    lose_model_file(&path);
    let report = measure(u128::MAX);
    assert_eq!(
        report.categories[&capacity::Category::CanonicalModel].additional_disk,
        manifest.stats().encoded_bytes + elements as u128 * 4,
    );
    let required = report
        .filesystems
        .iter()
        .map(|fs| fs.required)
        .sum::<u128>();
    let before = archive_sizes(&dir.0);
    assert!(matches!(
        reopen(required - unit),
        Err(Failure::CapacityPending(_))
    ));
    assert_eq!(archive_sizes(&dir.0), before);
    let mut restored = reopen(required).unwrap();
    assert_eq!(std::fs::read(&manifest_path).unwrap(), encoded);
    assert_eq!(restored.tip().release, pinned.release);
    assert_eq!(restored.tip().ledger.state(), pinned.ledger.state());
    assert_eq!(restored.tip().receipts, pinned.receipts);
    assert_eq!(restored.published.pin, pin);

    // Keep the scored model as an earlier checked publication, then select
    // a better branch whose final manifest is still the pinned zero model.
    restored.env.capacity_source = fixed_capacity(u128::MAX);
    let fork = restored.nodes[&scored].header().unwrap().parent;
    let side = next(&mut restored, fork, [0x93; 32], &[]);
    let best = next(&mut restored, side, [0x93; 32], &[]);
    restored.follow([]).unwrap();
    let final_tip = restored.tip();
    let final_pin = restored.published.pin;
    assert_eq!(final_tip.release.block_id, best);
    assert_eq!(final_tip.release.point.model, genesis.zero_model);
    drop(restored);

    lose_model_file(&manifest_path);
    lose_model_file(&path);
    let report = measure(u128::MAX);
    assert_eq!(
        report.categories[&capacity::Category::CanonicalModel].additional_disk,
        manifest.stats().encoded_bytes + elements as u128 * 4,
    );
    let required = report
        .filesystems
        .iter()
        .map(|fs| fs.required)
        .sum::<u128>();
    let before = archive_sizes(&dir.0);
    assert!(matches!(
        reopen(required - unit),
        Err(Failure::CapacityPending(_))
    ));
    assert_eq!(archive_sizes(&dir.0), before);
    let restored = reopen(required).unwrap();
    assert_eq!(std::fs::read(manifest_path).unwrap(), encoded);
    assert_eq!(restored.nodes[&scored].state.receipts, pinned.receipts);
    assert_eq!(restored.tip().release, final_tip.release);
    assert_eq!(restored.tip().ledger.state(), final_tip.ledger.state());
    assert_eq!(restored.published.pin, final_pin);
}

#[test]
fn missing_intermediate_edit_prefix_is_measured_before_installation() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let anchor = node.tip().release;
    let parent_id = node
        .stage(ordinary(&node, anchor.block_id, 1, &[]).unwrap())
        .unwrap();
    let parent = node.nodes[&parent_id].state.release;
    let rules = &node.env.rules;
    let limits = nacre_edit::Limits {
        edits: 2,
        ..rules.limits
    };
    let store = &node.env.store;
    let base = store.pin(&anchor, |_| Ok(())).unwrap();
    let pinned_parent = store.pin(&parent, |_| Ok(())).unwrap();
    let context = nacre_edit::TrialContext {
        anchor,
        rules: rules.terms.hash(),
        start: 1,
        trial: 0,
        first_inclusion: 2,
        last_inclusion: 2,
    };
    let mut locks = nacre_edit::AdmissionLocks::new(context, limits).unwrap();
    let mut prefix = nacre_edit::Prefix::from_live_parent(
        &base,
        &pinned_parent,
        context,
        limits,
        1,
        false,
        Vec::new(),
    )
    .unwrap();
    let mut input = BlockInput::default();
    let mut edits = Vec::new();
    let mut generated = Vec::new();
    for channel in [0, 1] {
        let mut payload = model_edit(base.manifest(), channel, 1.0, false);
        payload.operations.truncate(1);
        let raw = payload.encode(&limits).unwrap();
        let id = h(HashContext::EditPayload, &raw);
        let declaration = payload
            .declaration(0, &limits)
            .unwrap()
            .check(&base, context, &limits)
            .unwrap();
        let declaration = locks.admit(declaration).unwrap().unwrap();
        let candidate = prefix.apply(&declaration, &payload).unwrap();
        let (&digest, data) = candidate.fields().iter().next().unwrap();
        let field = data.to_vec();
        let model = candidate.manifest().clone();
        assert_eq!(store.put_field(&field).unwrap(), digest);
        store.put_manifest(&model).unwrap();
        edits.push(body::Accepted {
            core: &[],
            opening: RevealCore {
                context: nacre_rules::trials::TrainingContext {
                    net: (anchor.network.id(), anchor.fork),
                    anchor: anchor.block_id,
                    start: 1,
                    trial: 0,
                },
                payload: id,
                length: raw.len() as u64,
                commit: [0; 32],
                author: [0; 32],
                draw: [0; 32],
                salt: [0; 32],
                signals: 0,
            },
            authority: &[],
            quality: 0,
            credit: 0,
            gain: 0,
            after: model.model_hash(),
        });
        input.payloads.insert(id, raw);
        prefix.advance_for_evidence(candidate).unwrap();
        generated.push((model, digest, field));
    }
    let [(first, digest, field), (last, _, _)] = generated.as_slice() else {
        unreachable!()
    };
    assert!(!last.fields().contains_key(digest));
    std::fs::remove_file(store.manifest_path(first.model_hash())).unwrap();
    std::fs::remove_file(store.chunk_path(*digest)).unwrap();
    let before = archive_sizes(&dir.0);

    let measured = node
        .env
        .measure_replay(capacity::MemoryAllowance::new(
            node.env.capacity_source.memory(),
        ))
        .unwrap();
    super::regular::recover_prefix_geometry(
        &measured.store,
        (parent, anchor),
        rules,
        Exponents::default(),
        &edits,
        &input,
    )
    .unwrap();
    let mut plan = capacity::Plan::default();
    measured.plan_measured_writes(&mut plan).unwrap();
    let category = capacity::Category::CanonicalModel;
    let report = plan
        .checkpoint()
        .report(fixed_capacity(u128::MAX).as_ref())
        .unwrap();
    assert_eq!(
        report.categories[&category].additional_disk,
        first.stats().encoded_bytes + field.len() as u128
    );
    let required = report.filesystems[0].required;
    let unit = capacity::Source::filesystem(&capacity::Host, &dir.0)
        .unwrap()
        .allocation_unit
        .unwrap()
        .get() as u128;
    assert!(matches!(
        plan.checkpoint()
            .report(fixed_capacity(required - unit).as_ref())
            .unwrap()
            .admit(),
        Err(Failure::CapacityPending(_))
    ));
    assert_eq!(archive_sizes(&dir.0), before);
    plan.checkpoint()
        .report(fixed_capacity(required).as_ref())
        .unwrap()
        .admit()
        .unwrap();
    assert_eq!(
        &measured.store.read_manifest(first.model_hash()).unwrap(),
        first
    );
    assert_eq!(
        &measured.store.read_field(*digest, field.len() / 4).unwrap(),
        field
    );
    assert_eq!(
        &measured.store.read_manifest(last.model_hash()).unwrap(),
        last
    );
    assert_eq!(archive_sizes(&dir.0), before);

    super::regular::recover_prefix_geometry(
        store,
        (parent, anchor),
        rules,
        Exponents::default(),
        &edits,
        &input,
    )
    .unwrap();
    assert_eq!(
        std::fs::read(store.manifest_path(first.model_hash())).unwrap(),
        first.encode().unwrap()
    );
    assert_eq!(&std::fs::read(store.chunk_path(*digest)).unwrap(), field);
    assert_eq!(&store.read_manifest(last.model_hash()).unwrap(), last);
}

#[test]
fn unused_sibling_model_does_not_require_reinstallation() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let (mut original, input, _) = backed_candidate(&dir, &table);
    let header = BlockHeader::decode_exact(&input.header).unwrap();
    original.retain_sibling(input).unwrap();
    let path = original.env.store.manifest_path(header.model);
    assert!(path.is_file());
    drop(original);
    lose_model_file(&path);

    let report = capacity::preflight_local(
        &dir.0,
        &genesis(&table).genesis,
        &table,
        fixed_capacity(u128::MAX).as_ref(),
    )
    .unwrap();
    assert_eq!(
        report.categories[&capacity::Category::CanonicalModel].additional_disk,
        0
    );
    let reopened = node(&dir, &table);
    assert!(!path.exists());
    assert_ne!(reopened.tip().release.block_id, header.id());
}

#[test]
fn unrelated_scored_sibling_does_not_raise_switch_working_space() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let (mut node, sibling, payout) = backed_candidate(&dir, &table);
    let parent = BlockHeader::decode_exact(&sibling.header).unwrap().parent;
    let detached = next(&mut node, parent, payout, &[]);
    node.follow([]).unwrap();
    let branch = next(&mut node, parent, [0x93; 32], &[]);
    let winner = next(&mut node, branch, payout, &[]);
    let order = node.prefix(winner).unwrap();
    let old = node.selected_order().unwrap().clone();
    node.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(0),
        disk: Some(u128::MAX),
    });
    let Err(Failure::CapacityPending(report)) =
        node.check_retained_replay(&order, 164, &old, 163, 162, true)
    else {
        panic!("memory boundary must be reported");
    };
    node.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(u128::MAX),
        disk: Some(u128::MAX),
    });
    node.retain_sibling(sibling).unwrap();
    node.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(report.additional_memory),
        disk: Some(u128::MAX),
    });
    let changed = node.follow([]).unwrap();
    assert_eq!(changed.detach, [detached]);
    assert_eq!(changed.attach, [branch, winner]);
}

#[test]
fn cold_replay_under_a_separate_input_budget_reproduces_scored_history() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let (mut node, mut input, payout) = backed_candidate(&dir, &table);
    let scored_header = BlockHeader::decode_exact(&input.header).unwrap();
    let mut sibling_header = scored_header.clone();
    let parent = scored_header.parent;
    let common = node.prefix(parent).unwrap();
    let key = common.next_work_key().unwrap();
    let scored = node.stage(input.clone()).unwrap();
    node.follow([]).unwrap();
    assert_eq!(node.tip().release.block_id, scored);
    let proof = node.nodes[&scored]
        .panel
        .as_ref()
        .unwrap()
        .proof(scored, 0)
        .unwrap();
    assert!(!node.dispute([7; 32], &proof).unwrap());

    assert!(input.payloads.values().any(|bytes| !bytes.is_empty()));
    let example = node.retained_input(scored).unwrap();
    let example_bytes = example.header.len()
        + example.body.len()
        + example.payloads.values().map(Vec::len).sum::<usize>();
    let one_input = input_allocations::released_by(|| drop(example));
    assert!(one_input >= example_bytes);
    let ((), warm_peak) = input_allocations::measure_heap(|| {
        for _ in 0..16 {
            loop {
                sibling_header.nonce += 1;
                if sibling_header.verify_work(&key).is_ok() {
                    break;
                }
            }
            input.header = sibling_header.encode_to_vec();
            let sibling = node.retain_sibling(input.clone()).unwrap();
            let copy = node.inputs.load(&sibling).unwrap();
            assert_eq!(copy.body, input.body);
            assert_eq!(copy.payloads, input.payloads);
        }
    });
    assert!(warm_peak.input_peak <= 2 * one_input as u128);
    assert!(warm_peak.work_peak > 0);
    drop(input);

    // The producer independently computes its commitments with the native
    // settlement journal. Read the expected state and receipt root from the
    // supplied header before the node replays the winning suffix.
    let branch_input = payment(&node, parent, [0x93; 32], &[]).unwrap();
    let branch_header = BlockHeader::decode_exact(&branch_input.header).unwrap();
    let branch = node.stage(branch_input).unwrap();
    let winner_input = payment(&node, branch, payout, &[]).unwrap();
    let winner_header = BlockHeader::decode_exact(&winner_input.header).unwrap();
    let winner = winner_header.id();
    let release = Release::new(
        common.network(),
        winner_header.fork,
        winner,
        Point {
            height: winner_header.height,
            model: winner_header.model,
        },
    )
    .unwrap();
    let chainwork = (1..=common.height())
        .map(|height| u128::from(common.block(height).unwrap().header().work))
        .sum::<u128>()
        + u128::from(branch_header.work)
        + u128::from(winner_header.work);
    let pinned = winner_header.height - table.value(6, "Finality").unwrap() as u64;
    let pinned_id = common.id_at(pinned).unwrap();
    assert_eq!(node.stage(winner_input).unwrap(), winner);
    let change = node.follow([]).unwrap();
    assert_eq!(change.detach, [scored]);
    assert_eq!(change.attach, [branch, winner]);
    let warm_bytes = input_allocations::released_by(|| drop(node));

    let genesis = genesis(&table).genesis;
    let report = capacity::preflight_bootstrap(
        &dir.0,
        &genesis,
        &table,
        fixed_capacity(u128::MAX).as_ref(),
        false,
        None,
    )
    .unwrap();
    let reopen = |memory| {
        Coordinator::fixture_with_access(
            &dir.0,
            &genesis,
            &table,
            CatalogFixture,
            vec![],
            ArchiveAccess::Measured(
                Check::Sample,
                Arc::new(CapacityFixture {
                    memory: Some(memory),
                    disk: Some(u128::MAX),
                }),
            ),
        )
    };
    assert!(matches!(
        reopen(report.additional_memory - 1),
        Err(Failure::CapacityPending(_))
    ));
    let (cold, cold_peak) = input_allocations::measure_heap(|| reopen(report.additional_memory));
    let mut cold = cold.unwrap();
    assert!(cold_peak.input_peak <= 2 * one_input as u128);
    assert!(cold_peak.work_peak > 0 && cold_peak.peak <= report.additional_memory);
    eprintln!(
        "warm input/work peaks {}/{} bytes, cold input/work peaks {}/{} bytes, cold allowance {} bytes",
        warm_peak.input_peak,
        warm_peak.work_peak,
        cold_peak.input_peak,
        cold_peak.work_peak,
        report.additional_memory,
    );
    let tip = cold.tip();
    assert_eq!(tip.release, release);
    assert_eq!(tip.ledger.state().hash(), winner_header.state);
    assert_eq!(
        nacre_codec::merkle_root_iter(tip.receipts.iter().map(Encode::encode_to_vec)),
        winner_header.receipt_root
    );
    assert_eq!(tip.chainwork, chainwork);
    assert_eq!(cold.checkpoint(), (pinned, pinned_id));
    assert!(cold.orphans().is_empty());
    assert_eq!(
        cold.nodes[&scored].state.ledger.state().hash(),
        scored_header.state
    );
    let verdict = cold.verdict(scored, 0).unwrap();
    assert_eq!(verdict.proof, proof);
    assert!(!verdict.upheld);

    cold.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(one_input as u128 - 1),
        disk: Some(u128::MAX),
    });
    assert!(matches!(
        cold.retained_input(scored),
        Err(Failure::CapacityPending(_))
    ));
    drop(tip);
    let cold_bytes = input_allocations::released_by(|| drop(cold));
    assert_eq!(
        (warm_bytes, cold_bytes),
        (0, 0),
        "warm and cold live input bytes"
    );
}

#[test]
fn snapshot_accounts_for_distinct_comparison_panels() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let (mut node, input, _) = backed_candidate(&dir, &table);
    node.follow([]).unwrap();
    let mut header = BlockHeader::decode_exact(&input.header).unwrap();
    let key = node.selected_order().unwrap().next_work_key().unwrap();

    let mut alternative = input.clone();
    loop {
        header.nonce += 1;
        if header.verify_work(&key).is_ok() {
            break;
        }
    }
    alternative.header = header.encode_to_vec();
    let item_demand = |report: capacity::Report| {
        report.categories[&capacity::Category::ItemChecks].additional_memory
    };
    let one = item_demand(
        node.snapshot_capacity(0, std::slice::from_ref(&input))
            .unwrap(),
    );
    let both = item_demand(
        node.snapshot_capacity(0, &[input.clone(), alternative])
            .unwrap(),
    );
    let duplicate = item_demand(
        node.snapshot_capacity(0, &[input.clone(), input.clone()])
            .unwrap(),
    );
    let id = node.stage(input).unwrap();
    let (_, max_job) = node.source.reader().unwrap().capacity_index();
    let panel = node.nodes[&id]
        .panel
        .as_ref()
        .unwrap()
        .capacity_bytes(max_job);
    assert_eq!(duplicate, one);
    assert!(both >= one + panel, "{both} < {one} + {panel}");
}

#[test]
fn rejected_registration_slot_never_becomes_staged() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let scratch = Temp::new();
    let table = ParameterTable::private_tiny();
    let mut writer = node(&dir, &table);
    let origin = writer.tip().release.block_id;
    let first = next(&mut writer, origin, [1; 32], &[]);
    writer.follow([]).unwrap();
    let model = writer
        .env
        .store
        .read_manifest(writer.tip().release.point.model)
        .unwrap();
    let (enrolled, _) = register(
        &mut writer,
        first,
        &key(),
        &model_edit(&model, 0, 1.0, false),
        None,
    );
    assert_eq!(writer.nodes[&enrolled].state.registered.len(), 1);
    let slot = writer.inputs.record(&enrolled).unwrap().number;
    drop(writer);

    let path = dir.0.join(format!("chain/{slot:020}.nbe"));
    let mut raw = std::fs::read(&path).unwrap();
    assert_eq!(raw[0], 6);
    let mut reader = nacre_codec::Reader::new(&raw[1..]);
    let header_len = nacre_codec::VarU64::decode(&mut reader).unwrap().0;
    reader.take(header_len as usize).unwrap();
    let summary = raw.len() - reader.remaining();
    assert_eq!(&raw[summary..summary + 8], &1u64.to_le_bytes());
    raw[summary + 8] ^= 1;
    raw.truncate(raw.len() - archive::SEAL_BYTES as usize);
    archive::seal_fixture(slot, &mut raw);
    archive::write_journal_fixture(&path, &raw);
    archive::replace_fixture_inventory_row(&dir.0, slot);

    let inspected = Coordinator::fixture_with_access(
        &dir.0,
        &genesis(&table).genesis,
        &table,
        CatalogFixture,
        vec![],
        ArchiveAccess::Inspect {
            scratch: &scratch.0,
            reads: &mut crate::node::InspectionReadBudget::with_bytes(u64::MAX),
        },
    )
    .unwrap();
    assert!(inspected.inspection_incomplete());
    assert_eq!(inspected.tip().release.block_id, first);
    assert_eq!(
        (
            inspected.staged(enrolled),
            inspected.retained_input(enrolled).is_ok()
        ),
        (false, false)
    );
}

#[cfg(unix)]
#[test]
fn denied_original_record_stays_an_io_error_on_redelivery() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut writer = node(&dir, &ParameterTable::private_tiny());
    let origin = writer.tip().release.block_id;
    let original = payment(&writer, origin, [73; 32], &[]).unwrap();
    let duplicate = payment(&writer, origin, [73; 32], &[]).unwrap();
    assert_eq!(duplicate.header, original.header);
    let id = writer.stage(original).unwrap();
    let slot = writer.inputs.record(&id).unwrap().number;
    let path = dir.0.join(format!("chain/{slot:020}.nbe"));
    let metadata = std::fs::metadata(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::File::open(&path).is_ok() {
        std::fs::set_permissions(&path, metadata.permissions()).unwrap();
        return;
    }
    let result = writer.stage(duplicate);
    std::fs::set_permissions(&path, metadata.permissions()).unwrap();
    assert!(
        matches!(result, Err(Failure::Io(ref error)) if error.kind() == std::io::ErrorKind::PermissionDenied),
        "{result:?}"
    );
    assert_eq!(std::fs::metadata(path).unwrap().ino(), metadata.ino());
}

#[cfg(not(windows))]
#[test]
fn metered_inspection_accounts_for_the_winning_suffix_after_a_reorg() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let clean = Temp::new();
    let scratch = Temp::new();
    let table = ParameterTable::private_tiny();
    let mut writer = node(&dir, &table);
    let origin = writer.tip().release.block_id;
    let a = next(&mut writer, origin, [1; 32], &[]);
    writer.follow([]).unwrap();
    assert_eq!(writer.tip().release.block_id, a);
    let b = next(&mut writer, origin, [2; 32], &[]);
    let c = next(&mut writer, b, [2; 32], &[]);
    writer.follow([]).unwrap();
    assert_eq!(writer.tip().release.block_id, c);
    // Replaying the second Head reloads B and C and revalidates the detached
    // A, whose fingerprint is not cached during inspection.
    let suffix_bytes = [a, b, c]
        .iter()
        .map(|id| writer.inputs.record(id).unwrap().bytes)
        .sum::<u64>();
    let latest = writer.archive.last_record().unwrap();
    drop(writer);

    archive::private_dir(&clean.0.join("chain")).unwrap();
    archive::private_dir(&clean.0.join("exam")).unwrap();
    let copy = |name: &str| {
        let raw = std::fs::read(dir.0.join(name)).unwrap();
        archive::write_inspection_fixture(&clean.0.join(name), &raw);
        raw.len() as u64
    };
    let initial = copy("chain/00000000000000000000.nbe")
        + copy("exam/length.v1")
        + copy("exam/objects.v1")
        + copy("chain/committed-end")
        + copy("chain/commit-index")
        + 2 * (1..=latest)
            .map(|i| copy(&format!("chain/{i:020}.nbe")))
            .sum::<u64>();
    for demand in [initial + suffix_bytes - 1, initial + suffix_bytes] {
        let mut reads = crate::node::InspectionReadBudget::with_bytes(demand);
        let inspected = Coordinator::fixture_with_access(
            &clean.0,
            &genesis(&table).genesis,
            &table,
            CatalogFixture,
            vec![],
            ArchiveAccess::Inspect {
                scratch: &scratch.0,
                reads: &mut reads,
            },
        );
        if demand < initial + suffix_bytes {
            assert!(
                matches!(
                    inspected,
                    Err(Failure::StagingCapacity(archive::INSPECTION_READ_CAPACITY))
                ),
                "remaining {}",
                reads.remaining()
            );
        } else {
            assert_eq!(inspected.unwrap().tip().release.block_id, c);
            assert_eq!(reads.remaining(), 0);
        }
    }
}
