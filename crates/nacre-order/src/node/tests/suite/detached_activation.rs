//! A detached policy-1 activation is revalidated under its own grammar.
//! A snapshot stages a v7 lookback, and a damaged final Head leaves the
//! earlier publication. A cached verdict is written inside the shared
//! record phase, and a retained sibling's target is loaded inside the
//! shared dispute reservation.

use super::super::*;
use super::transition_selection::{active_transfer, bridge_fixture, isolated, recalculate_body};
use crate::node::capacity::Report;
use crate::node::policy1::usage::{Request, Row, Use};
use crate::{BlockVersion, HeaderEnvelope};
use nacre_codec::merkle_root;
use nacre_ledger::ScoreTemplate;
#[cfg(unix)]
use std::fs;

fn host(memory: Option<u128>) -> CapacityFixture {
    CapacityFixture {
        disk: Some(u128::MAX),
        memory,
    }
}

fn waited<T: std::fmt::Debug>(result: Result<T>) -> Report {
    match result {
        Err(Failure::CapacityPending(report)) => *report,
        other => panic!("expected a capacity wait, got {other:?}"),
    }
}

/// A one-buffer request whose admitted peak is exactly `limit`.
fn exact(row: Row, usage: Use, limit: u128) -> Request {
    let mut probe = Request::staged(row);
    probe.hold(usage, 0, 0..=0).unwrap();
    let scratch = probe.scratch();
    let mut request = Request::staged(row);
    request.hold(usage, limit - scratch, 0..=0).unwrap();
    assert_eq!(request.peak(), Some(limit));
    request
}

/// The bridge fixture node at its pre-activation parent (height 4) with the
/// locked proposal due at height 5.
fn bridge_parent(dir: &Temp) -> (Coordinator<impl CatalogSource + Clone, Fixture>, Hash) {
    let (mut node, proposal, _) = bridge_fixture(dir);
    let mut action = vec![50];
    proposal.encode(&mut action);
    let prior_id = parent_id(&node);
    let input = ordinary(&node, prior_id, 1, &[signed_at(isolated(), 2, 0, &action)]).unwrap();
    let posted = node.stage(input).unwrap();
    let parent = &node.nodes[&posted].state;
    let mut locked = parent.upgrades.clone();
    locked.starts(proposal.start);
    let closing = locked
        .finish(
            proposal.timeout - 1,
            [(1 << proposal.bit, 100)],
            parent.ledger.ledger(),
        )
        .unwrap();
    let order = &node.cursors[&posted];
    let mut refund = parent
        .ledger
        .begin_height(
            &parent.rules.terms,
            BlockContext {
                net: isolated(),
                genesis: order.genesis_id(),
                parent: posted,
                pool: order.active().pool,
                kind: BlockKind::Ordinary(attempt(isolated(), order.opening().unwrap().0)),
            },
        )
        .unwrap();
    refund.defer_proposal_closing(closing);
    let close = HeightClose {
        accepted: &[],
        gain: 0,
        model: parent.release.point.model,
        minimum: parent.ledger.state().minimum,
        upgrade: parent.upgrades.commitment(proposal.base).unwrap(),
        producer: [1; 32],
    };
    let input = ordinary(&node, posted, 1, &[]).unwrap();
    let mut score =
        ScoreTemplate::decode_exact(&input.header[..crate::HEADER_PREFIX_BYTES]).unwrap();
    score.state = refund.preview_state(close).unwrap().hash();
    let refunded = refund.close(close, &score, None, 0).unwrap().settled;
    let scheduled = node.stage(input).unwrap();
    Arc::make_mut(&mut node.nodes.get_mut(&scheduled).unwrap().state).ledger = refunded;
    let pre_activation = advance(&mut node, scheduled, 4, 1);
    let mut parent = (*node.nodes[&pre_activation].state).clone();
    parent.upgrades = locked;
    let lock = &mut parent.upgrades.live.get_mut(&proposal.bit).unwrap().row;
    (lock.lock, lock.activation) = (Some(4), Some(5));
    node.nodes.get_mut(&pre_activation).unwrap().state = Arc::new(parent);
    (node, pre_activation)
}

/// A rowless policy-1 activation at height 5, optionally carrying one v7
/// transfer that stays valid through `expiry`.
fn activation<S: CatalogSource + Clone>(
    node: &Coordinator<S, Fixture>,
    pre_activation: Hash,
    expiry: Option<u64>,
) -> (BlockInput, Option<Vec<u8>>) {
    use crate::node::replay::{TemplateFields, preview_template};
    let parent = &node.nodes[&pre_activation].state;
    let order = &node.cursors[&pre_activation];
    let prepared = node
        .env
        .prepare_activation(order, parent, isolated(), &mut node.source.clone())
        .unwrap()
        .unwrap();
    let transition = prepared.success().unwrap();
    let successor = prepared.successor.unwrap();
    let due = parent.upgrades.due(5).unwrap();
    let mut active = order.active().clone();
    active.rules = successor.definition.hash();
    active.pool = successor.definition.pool;
    active.parameters = successor.rules.order.clone();
    let mut journal = parent
        .ledger
        .begin_staggered_height_with_upgrades(
            &successor.rules.terms,
            BlockContext {
                net: isolated(),
                genesis: order.genesis_id(),
                parent: pre_activation,
                pool: active.pool,
                kind: BlockKind::Activation { migration: false },
            },
            None,
            Some(due.row.id),
            parent.upgrades.retiring(),
        )
        .unwrap();
    let mut input = BlockInput::default();
    input.body.extend([7, 0, 0]);
    let wire = expiry.map(|expiry| active_transfer(parent, &successor.rules, isolated(), expiry));
    match &wire {
        Some(wire) => {
            let tx = SignedTx::read(
                &mut Reader::new(wire),
                successor.rules.terms.authority_policy(),
            )
            .unwrap();
            journal
                .include_transaction(&tx.request(isolated(), parent.ledger.state().base_rate))
                .unwrap();
            journal.execute_actions().unwrap();
            assert_eq!(journal.receipts()[0].outcome, Outcome::Success);
            input.body.push(1);
            input.body.extend(wire);
        }
        None => input.body.push(0),
    }
    Some(transition.hash()).encode(&mut input.body);
    input.body.extend([0, 0]);
    let mut book = parent.upgrades.clone();
    book.starts(5);
    book.activate(due, 5, 0);
    let close = HeightClose {
        accepted: &[],
        gain: 0,
        model: transition.model,
        minimum: transition.minimum,
        upgrade: book.commitment(active.rules).unwrap(),
        producer: [1; 32],
    };
    input.header = preview_template(
        order,
        &journal,
        close,
        TemplateFields {
            active: &active,
            time_ms: order.median_at(order.height()).unwrap() + 1,
            parameters: active.parameters.hash(),
            items: None,
            improving: false,
            parent_improvements: parent.ledger.improvements(),
            body: &input.body,
            package_bytes: input.body.len() as u64,
            part_root: merkle_root(&[&input.body]),
            bond: 0,
            grant: None,
        },
    )
    .unwrap()
    .encode_to_vec();
    input.header.extend([0; 17]); // No score authority and initial nonce.
    recalculate_body(&mut input, order, BlockVersion::Active);
    (input, wire)
}

/// A node that published an activation carrying a v7
/// transaction detaches it for a competing activation of the same parent.
/// The orphan check reads the detached body under the block's own checked
/// version and settling rules, so the transfer returns to the pool for the
/// winning branch instead of failing the switch with the parent's v6 grammar.
#[test]
fn detached_activation_returns_its_v7_transactions() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (mut node, pre_activation) = bridge_parent(&dir);
    let (published, transfer) = activation(&node, pre_activation, Some(80));
    let (competing, _) = activation(&node, pre_activation, None);
    let published = node.stage(published).unwrap();
    let competing = node.stage(competing).unwrap();
    assert_ne!(published, competing);
    for id in [published, competing] {
        assert_eq!(node.nodes[&id].header().unwrap().height, 5);
        assert_eq!(node.nodes[&id].state.rules.terms.block_version(), 7);
    }
    assert_eq!(node.nodes[&published].header().unwrap().tx_count, 1);
    let change = Switch {
        common_height: 4,
        detach: vec![published],
        attach: vec![competing],
    };
    let tip = Arc::clone(&node.nodes[&competing].state);
    let kept = node
        .revalidate_orphans(
            &change,
            &tip,
            &node.cursors[&competing],
            &node.cursors[&published],
            None,
        )
        .unwrap();
    assert_eq!(kept, [transfer.unwrap()]);
}

/// A snapshot whose missing lookback holds a policy-1
/// activation stages it after validation. The staging pass deduplicates by
/// the versioned envelope's ID, as the preview selected it.
#[test]
fn snapshot_stages_a_v7_lookback() {
    use nacre_codec::ListProof;
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (mut node, pre_activation) = bridge_parent(&dir);
    let (input, _) = activation(&node, pre_activation, Some(80));
    let id = HeaderEnvelope::decode_framed(&input.header).unwrap().id();

    // A genesis snapshot of this node: no ledger leaves, the genesis upgrade
    // state and the genesis model.
    let mut zero = node.prefix(pre_activation).unwrap();
    zero.truncate(0).unwrap();
    let genesis = zero.genesis_id();
    let state = Arc::clone(&node.nodes[&genesis].state);
    let rules = zero.active().rules;
    let mut leaves = vec![1, 0];
    0u64.encode(&mut leaves);
    let upgrade = UpgradeState::genesis(rules).encode_to_vec();
    let manifest = node
        .env
        .store
        .read_manifest(state.release.point.model)
        .unwrap()
        .encode()
        .unwrap();
    let parts: [&[u8]; 3] = [&leaves, &upgrade, &manifest];
    let refs: Vec<_> = parts
        .iter()
        .enumerate()
        .map(|(i, part)| {
            let mut wire = vec![i as u8];
            0u64.encode(&mut wire);
            (part.len() as u32).encode(&mut wire);
            h(HashContext::SnapshotPart, part).encode(&mut wire);
            wire
        })
        .collect();
    let mut index = vec![2, 0];
    isolated().network_id().encode(&mut index);
    isolated().fork_id().encode(&mut index);
    0u64.encode(&mut index);
    genesis.encode(&mut index);
    state.ledger.state().encode(&mut index);
    state.release.point.model.encode(&mut index);
    rules.encode(&mut index);
    merkle_root(&refs).encode(&mut index);
    3u64.encode(&mut index);
    let mut page = vec![1, 0];
    h(HashContext::SnapshotIndex, &index).encode(&mut page);
    0u64.encode(&mut page);
    page.push(3);
    for (i, item) in refs.iter().enumerate() {
        page.extend(item);
        ListProof::build(&refs, i as u64).unwrap().encode(&mut page);
    }

    assert!(!node.nodes.contains_key(&id));
    node.import_snapshot(&index, &[&page], &parts, vec![input])
        .unwrap();
    assert_eq!(parent_id(&node), id);
    assert_eq!(node.tip().rules.terms.block_version(), 7);
    assert_eq!(node.tip().receipts[0].outcome, Outcome::Success);
}

/// The final Head's tip names an unknown block after
/// local damage that keeps the file length. Admission sizes the model from
/// the last resolvable publication; inspection opens at the earlier checked
/// point and reports the damaged slot as missing data.
#[cfg(unix)]
#[test]
fn damaged_final_head_keeps_the_earlier_publication() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let scratch = Temp::new();
    let table = ParameterTable::private_tiny();
    let genesis = tiny_genesis::genesis(&table).genesis;
    let mut writer = dir.current_node();
    let first = ordinary(&writer, parent_id(&writer), 1, &[]).unwrap();
    let first = writer.stage(first).unwrap();
    writer.follow([]).unwrap();
    let release = writer.tip().release;
    let second = ordinary(&writer, first, 1, &[]).unwrap();
    let second = writer.stage(second).unwrap();
    writer.follow([]).unwrap();
    assert_eq!(parent_id(&writer), second);
    drop(writer);

    let mut records: Vec<_> = fs::read_dir(dir.0.join("chain"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension().is_some_and(|ext| ext == "nbe")
                && path
                    .file_stem()
                    .is_some_and(|stem| stem != "00000000000000000000")
        })
        .collect();
    records.sort();
    let last = records.last().unwrap();
    let mut raw = fs::read(last).unwrap();
    assert_eq!(raw[0], 3, "the final record is the second Head");
    assert_eq!(raw[1..33], second);
    raw[1] ^= 0xff;
    fs::write(last, &raw).unwrap();

    let prepared = capacity::prepare_inspection(
        (&dir.0, &scratch.0),
        &genesis,
        &table,
        0,
        fixed_capacity(u128::MAX).as_ref(),
    )
    .unwrap();
    let reader = Coordinator::fixture_with_access(
        &dir.0,
        &genesis,
        &table,
        Source,
        vec![],
        ArchiveAccess::Prepared {
            scratch: &scratch.0,
            snapshot: Box::new(prepared.snapshot),
            bootstrap: Box::new(prepared.bootstrap),
            reads: &mut crate::node::InspectionReadBudget::with_bytes(u64::MAX),
        },
    )
    .unwrap();
    assert_eq!(reader.tip().release, release);
    assert!(reader.inspection_incomplete());
    assert!(matches!(
        reader.inspection_failure(),
        Some(Failure::MissingData)
    ));
}

/// After an interrupted journal sync the verdict and its
/// charge are cached. A retry with no shared headroom left waits for the
/// record phase instead of writing outside it; once a reader releases its
/// reservation the retry writes the cached verdict without scoring again.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn cached_verdict_waits_for_the_shared_record_phase() {
    use crate::node::descriptor_tests::fail_sync;

    const HOST: u128 = 1 << 40;
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let (mut writer, input, _) = tiny_genesis::backed_candidate_from(dir.current_node(), &table);
    let id = writer.stage(input).unwrap();
    writer.follow([]).unwrap();
    let proof = writer.nodes[&id]
        .panel
        .as_ref()
        .unwrap()
        .proof(id, 0)
        .unwrap();
    writer.env.capacity_source = Arc::new(host(Some(HOST)));
    let peer = [7; 32];
    let result = fail_sync("journal", 28, true, || writer.dispute(peer, &proof));
    assert!(matches!(result, Err(Failure::Io(error)) if error.raw_os_error() == Some(28)));
    let cached = writer.verdict(id, 0).unwrap().upheld;
    let charged = writer.dispute_usage(peer, id).unwrap();
    // The interrupted sync leaves the record uncommitted.
    let committed_end = dir.0.join("chain/committed-end");
    let uncommitted = fs::read(&committed_end).unwrap();

    let reader = writer
        .usage
        .try_reserve(
            exact(Row::History, Use::Readers, HOST),
            writer.env.capacity_source.as_ref(),
        )
        .unwrap();
    let report = waited(writer.dispute(peer, &proof));
    assert_eq!(report.fit(), capacity::Fit::Short);
    assert_eq!(report.available_memory, Some(0));
    assert_eq!(fs::read(&committed_end).unwrap(), uncommitted);
    assert_eq!(writer.dispute_usage(peer, id).unwrap(), charged);
    assert_eq!(writer.verdict(id, 0).unwrap().upheld, cached);
    drop(reader);

    assert_eq!(writer.dispute(peer, &proof).unwrap(), cached);
    assert_ne!(fs::read(&committed_end).unwrap(), uncommitted);
    assert_eq!(writer.dispute_usage(peer, id).unwrap(), charged);
    assert_eq!(writer.usage.reserved(), 0);
}

/// A reader holds all headroom of a fixed host and the
/// retained record is removed. The dispute waits for the ledger before it
/// touches the record, so the wait is reported, not the missing record.
/// Once the reader is gone the dispute reads the record; restored, the
/// record is checked within one reservation that the ledger gets back.
#[test]
fn retained_sibling_waits_for_the_ledger_before_loading() {
    const HOST: u128 = 1 << 40;
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let (mut writer, input, _) = tiny_genesis::backed_candidate_from(dir.current_node(), &table);
    let parent = BlockHeader::decode_exact(&input.header).unwrap().parent;
    let (_, proof) = tiny_genesis::item_evidence(&writer, parent, &input);
    let id = writer.retain_sibling(input).unwrap();
    assert!(!writer.nodes.contains_key(&id));
    writer.env.capacity_source = Arc::new(host(Some(HOST)));
    let records = writer.archive.last_record().unwrap();
    let path = super::super::spill::input_path(&dir, &writer, id);
    let record = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    let peer = [7; 32];
    let before = writer.dispute_usage(peer, id).unwrap();

    let reader = writer
        .usage
        .try_reserve(
            exact(Row::History, Use::Readers, HOST),
            writer.env.capacity_source.as_ref(),
        )
        .unwrap();
    let report = waited(writer.dispute(peer, &proof));
    assert_eq!(report.fit(), capacity::Fit::Short);
    assert_eq!(report.available_memory, Some(0));
    assert!(!writer.inputs.has_missing());
    assert_eq!(writer.dispute_usage(peer, id).unwrap(), before);
    assert_eq!(writer.usage.live(), 1);
    drop(reader);

    assert!(matches!(
        writer.dispute(peer, &proof),
        Err(Failure::Pending)
    ));
    assert!(writer.inputs.has_missing());
    assert_eq!(writer.usage.reserved(), 0);
    std::fs::write(&path, &record).unwrap();
    assert!(!writer.dispute(peer, &proof).unwrap());
    assert_eq!(writer.archive.last_record().unwrap(), records + 1);
    assert_eq!(writer.usage.reserved(), 0);
    assert_eq!(writer.usage.live(), 0);
}

/// A reservation regrown in place holds one amount on
/// the ledger and keeps its phase. A grow that does not fit beside the
/// other live reservations waits and keeps the current amount; a shared
/// reservation cannot grow.
#[test]
fn reservation_grows_in_place() {
    use crate::node::policy1::usage::Admission;

    const HOST: u128 = 1 << 40;
    const FIRST: u128 = 1 << 30;
    const GROWN: u128 = 1 << 31;
    let ledger = Arc::new(Admission::default());
    let source = host(Some(HOST));
    let memory = capacity::MemoryAllowance::new(Some(HOST));
    let grow = |reservation: &mut crate::node::policy1::usage::Reservation, limit| {
        reservation.try_grow(exact(Row::Checks, Use::Sibling, limit), &source, memory)
    };
    let mut held = ledger
        .try_reserve_with_memory(exact(Row::Checks, Use::Sibling, FIRST), &source, memory)
        .unwrap();
    held.enter(0).unwrap();
    let other = ledger
        .try_reserve(exact(Row::History, Use::Readers, HOST - GROWN), &source)
        .unwrap();
    grow(&mut held, GROWN).unwrap();
    assert_eq!((ledger.reserved(), ledger.live()), (HOST, 2));
    assert_eq!((held.limit(), held.phase()), (GROWN, Some(0)));

    let report = waited(grow(&mut held, GROWN + 1));
    assert_eq!(report.memory_shortfall, Some(1));
    assert_eq!((ledger.reserved(), held.limit()), (HOST, GROWN));
    let clone = held.clone();
    assert!(matches!(
        grow(&mut held, GROWN),
        Err(Failure::StagingCapacity(_))
    ));
    drop((clone, other));
    grow(&mut held, HOST).unwrap();
    assert_eq!((ledger.reserved(), ledger.high_water()), (HOST, HOST));
    drop(held);
    assert_eq!((ledger.reserved(), ledger.live()), (0, 0));
}
