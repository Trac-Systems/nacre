//! A fault found by the private sample of a staged policy-1 landing is
//! confirmed by the public two-job verifier, recorded as a local verdict,
//! excluded and relayed, and survives restart. The relayed ItemDispute 3
//! waits on a second node until its target is installed there; that node's
//! own sample proves the same bytes, and a peer's complaint is judged there
//! by the same verifier, independently of any filing, fee or balance.
//!
//! The faulty landing is the valid one with two stored guard rows whose
//! child reply histories were changed in place. Each still frames and parses
//! to its committed verdict, so replay accepts the block. Only rerunning the
//! child model shows that it never produced them.

use super::super::*;
use super::active_freeze::{Scored, enrollment, landing, register, seal, with_tokenizer};
use super::transition_selection::activated_with;
use crate::{
    HeaderEnvelope,
    node::{
        archive::Record,
        policy1::verdict::{Evidence, Reason},
    },
};
use nacre_codec::{VarU64, merkle_root_iter};

/// The relaying node and an unfunded reporter, as seen by the second node.
const ORIGIN: Hash = [0x5a; 32];
const PEER: Hash = [0x5b; 32];
/// `[7, 0, 0, 0, 0, 1]`, anchor, a, j, s, draw input, seed and view precede
/// the Draw ID in the landing body.
const DRAW_AT: usize = 6 + 32 + 3 * 8 + 3 * 32;

/// Byte length of one ItemResult 3: comparison, position, kind, ordinal,
/// two ScoreRows and, from kind 17, two histories.
fn row_length(raw: &[u8]) -> usize {
    let mut r = Reader::new(raw);
    r.take(16).unwrap();
    let kind = u8::decode(&mut r).unwrap();
    r.take(4).unwrap();
    for _ in 0..2 {
        r.take(8).unwrap();
        let checks = VarU64::decode(&mut r).unwrap().0 as usize;
        r.take(8 * checks).unwrap();
    }
    if kind >= 17 {
        for _ in 0..2 {
            let ids = VarU64::decode(&mut r).unwrap().0 as usize;
            r.take(4 * ids).unwrap();
        }
    }
    raw.len() - r.remaining()
}

/// The exact row bytes of the item proof at `index`.
fn row(proof: &[u8]) -> &[u8] {
    let raw = &proof[34..];
    &raw[..row_length(raw)]
}

/// Offset and IDs of the child history of a stored guard row.
fn child_history(raw: &[u8]) -> (usize, Vec<u32>) {
    let mut r = Reader::new(&raw[39..]);
    let ids = VarU64::decode(&mut r).unwrap().0 as usize;
    r.take(4 * ids).unwrap();
    let start = raw.len() - r.remaining();
    let mut r = Reader::new(&raw[start..]);
    let ids = VarU64::decode(&mut r).unwrap().0 as usize;
    let at = raw.len() - r.remaining();
    let history = raw[at..at + 4 * ids]
        .as_chunks::<4>()
        .0
        .iter()
        .map(|id| u32::from_le_bytes(*id))
        .collect();
    (at, history)
}

/// The valid landing with the child replies of the first `count` stored
/// guard rows changed where the guard still reaches the committed verdict.
/// Returns the resealed sibling and the changed indices. Both blocks are
/// built on the parent's cursor, before either is staged.
fn faulty<S: CatalogSource + Clone>(
    node: &Coordinator<S, Fixture>,
    parent: Hash,
    honest: &BlockInput,
    count: usize,
) -> (BlockInput, Vec<usize>) {
    let candidate = node
        .env
        .replay(
            &node.service_branch(&node.cursors[&parent]),
            &node.nodes[&parent].state,
            honest,
            &mut node.source.clone(),
            &node.inputs,
            None,
            capacity::MemoryAllowance::new(Some(u128::MAX)),
        )
        .unwrap();
    let good = candidate.block.id();
    let header = candidate.block.header().clone();
    let panel = candidate.panel.as_ref().unwrap();
    let draw: Hash = honest.body[DRAW_AT..DRAW_AT + 32].try_into().unwrap();
    let ends = [&panel.models[0], &panel.models[1]].map(|model| model.model_hash());
    let leaf = |raw: &[u8]| {
        h(
            HashContext::ExamResult,
            &[&[3, 0][..], &draw, &ends[0], &ends[1], raw].concat(),
        )
    };
    let mut rows: Vec<Vec<u8>> = (0..header.item_count as usize)
        .map(|index| row(&panel.proof(good, index).unwrap()).to_vec())
        .collect();
    assert_eq!(
        merkle_root_iter(rows.iter().map(|raw| leaf(raw))),
        header.item_root
    );
    let tokenizer = node.env.tokenizer.as_deref();
    let mut body = honest.body.clone();
    let mut changed = Vec::new();
    for (index, raw) in rows.iter_mut().enumerate() {
        if changed.len() == count {
            break;
        }
        if !(17..=24).contains(&raw[16]) {
            continue;
        }
        let position = u64::from_le_bytes(raw[8..16].try_into().unwrap()) as usize;
        let value = u64::from_le_bytes(raw[30..38].try_into().unwrap());
        let job = &panel.jobs()[position];
        let (at, ids) = child_history(raw);
        let replaced = (0..ids.len()).find_map(|slot| {
            let id = ids[slot];
            [id ^ 1, id + 1, id.wrapping_sub(1), 0, 1]
                .into_iter()
                .filter(|&other| {
                    other != id
                        && other < nacre_text::BASE_VOCAB_SIZE
                        && !nacre_text::is_stop(id)
                        && !nacre_text::is_stop(other)
                })
                .find(|&other| {
                    let mut wrong = ids.clone();
                    wrong[slot] = other;
                    job.validate_guard_history(
                        &wrong,
                        nacre_text::VOCAB_SIZE as usize,
                        value,
                        tokenizer,
                    )
                    .is_ok()
                })
                .map(|other| (slot, other))
        });
        let Some((slot, other)) = replaced else {
            continue;
        };
        let start = body
            .windows(raw.len())
            .position(|bytes| bytes == raw.as_slice())
            .expect("row in body");
        raw[at + 4 * slot..at + 4 * slot + 4].copy_from_slice(&other.to_le_bytes());
        body[start..start + raw.len()].copy_from_slice(raw);
        changed.push(index);
    }
    assert_eq!(changed.len(), count, "changeable guard replies");
    let input = seal(
        node,
        parent,
        body,
        honest.payloads.clone(),
        Some(Scored {
            count: header.item_count,
            root: merkle_root_iter(rows.iter().map(|raw| leaf(raw))),
            gain: header.gain,
            model: header.model,
        }),
    );
    (input, changed)
}

/// Journal files whose bytes include `proof`. Only regular files are records:
/// on Windows `chain/redo-<name>.nbe` is the redo publication folder.
fn records_with(dir: &Path, proof: &[u8]) -> usize {
    std::fs::read_dir(dir.join("chain"))
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_type().unwrap().is_file())
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "nbe"))
        .filter(|path| {
            std::fs::read(path)
                .unwrap()
                .windows(proof.len())
                .any(|bytes| bytes == proof)
        })
        .count()
}

/// Drop the in-memory result of staging `id`, as a restart has not yet
/// replayed its journal record, and replay that record exactly as `open`.
fn replay_block<S: CatalogSource + Clone>(
    node: &mut Coordinator<S, Fixture>,
    id: Hash,
    proof: Option<Vec<u8>>,
) -> Result<()> {
    let saved = node.inputs.repairs(&id).last().unwrap();
    let (location, checked, models) = (saved.location, saved.checked, saved.models.clone());
    let input = node.inputs.load(&id).unwrap();
    node.nodes.remove(&id);
    node.excluded.remove(&id);
    node.verdicts.retain(|&(target, _), _| target != id);
    for entry in node.nodes.values_mut() {
        entry.children.retain(|&child| child != id);
    }
    node.replay_record(
        Record::Block(input, proof, checked),
        location,
        models,
        (&mut Vec::new(), &mut Vec::new()),
        None,
        &mut None,
    )
    .map_err(|(ReplayFailure::Record(error) | ReplayFailure::Local(error))| error)
}

/// Replay a journaled verdict record exactly as `open` does.
fn replay_verdict<S: CatalogSource + Clone>(
    node: &mut Coordinator<S, Fixture>,
    target: Hash,
    verdict: Verdict,
) -> Result<()> {
    let location = node.inputs.record(&target).unwrap();
    node.replay_record(
        Record::Proof(verdict),
        location,
        None,
        (&mut Vec::new(), &mut Vec::new()),
        None,
        &mut None,
    )
    .map_err(|(ReplayFailure::Record(error) | ReplayFailure::Local(error))| error)
}

fn journal<S: CatalogSource + Clone>(node: &Coordinator<S, Fixture>) -> u64 {
    node.archive.last_record().unwrap()
}

fn work<S: CatalogSource + Clone>(node: &Coordinator<S, Fixture>, id: Hash, index: usize) -> u128 {
    node.dispute_panel(id).pair_work(index).unwrap()
}

#[test]
fn sampled_active_fault_is_recorded_relayed_and_judged_on_a_second_node() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let (mut node, active, recorded) = activated_with(&dir, None);
    with_tokenizer(&mut node);
    let registered = register(&node, active);
    let enrollment = enrollment(&node, active, &registered);
    let enrolled = node.stage(enrollment.clone()).unwrap();
    let trial = node.cursors[&enrolled].trial_at(6).unwrap();
    let parent = advance(&mut node, enrolled, trial.heights.b - 1, 1);
    // Windows spools only in a private directory.
    let scratch = dir.0.join("producer");
    crate::node::archive::private_dir(&scratch).unwrap();
    let honest = landing(&node, parent, &registered, &scratch).input;
    let params = node.cursors[&parent].active().parameters.clone();
    let id_of = |input: &BlockInput| {
        HeaderEnvelope::decode_bounded(&input.header, &params)
            .unwrap()
            .id()
    };
    let (bad_input, changed) = faulty(&node, parent, &honest, 2);
    let good = node.stage(honest.clone()).unwrap();
    assert_eq!(good, id_of(&honest));
    node.follow([]).unwrap();
    assert!(node.evidence().next().is_none());
    let bad = id_of(&bad_input);
    assert_ne!(bad, good);
    let [first, second] = changed[..] else {
        unreachable!()
    };

    // The full private check of the staged landing returns the canonical
    // proof of the first changed row. Staging confirms it through the public
    // verifier, records a local mismatch, excludes the block and offers
    // exactly that proof for relay. The check stops at the first fault.
    let published = node.tip().ledger.state().clone();
    let result = node.stage(bad_input.clone());
    assert!(
        matches!(result, Err(Failure::Mismatch(id)) if id == bad),
        "{result:?}"
    );
    let sampled = node.verdict(bad, first).unwrap().clone();
    assert!(sampled.upheld && sampled.local);
    assert_eq!(Reason::of(sampled.upheld).as_str(), "item-mismatch");
    let panel = node.nodes[&bad].panel.as_ref().unwrap();
    assert_eq!(sampled.proof, panel.proof(bad, first).unwrap());
    let evidence = Evidence::read(&sampled.proof).unwrap().unwrap();
    assert_eq!(
        (evidence.target, evidence.index, evidence.count),
        (bad, first as u64, panel.item_count())
    );
    assert!(node.verdict(bad, second).is_none());
    assert!(node.excluded(bad));
    assert_eq!(
        node.evidence().collect::<Vec<_>>(),
        [sampled.proof.as_slice()]
    );
    assert_eq!(node.read(Select::Head).unwrap().at().block_id, good);
    assert_eq!(node.tip().ledger.state(), &published);
    // The block record keeps the proof. A retry records nothing more.
    assert_eq!(records_with(&dir.0, &sampled.proof), 1);
    let recorded_end = journal(&node);
    assert!(matches!(
        node.stage(bad_input.clone()),
        Err(Failure::Mismatch(id)) if id == bad
    ));
    assert_eq!(journal(&node), recorded_end);
    let honest_row = node.nodes[&bad]
        .panel
        .as_ref()
        .unwrap()
        .proof(bad, 0)
        .unwrap();
    let later_fault = node.nodes[&bad]
        .panel
        .as_ref()
        .unwrap()
        .proof(bad, second)
        .unwrap();

    // The active proof still binds to its retained target after exclusion.
    let bad_at = node.nodes[&bad].state.release.into();
    let pin = node.read(Select::Head).unwrap();
    assert_eq!(
        pin.retained_item_header(bad).unwrap().version(),
        crate::BlockVersion::Active
    );
    assert_eq!(
        pin.retained_item_index(bad_at, evidence.comparison, evidence.position)
            .unwrap(),
        first
    );
    let local = [0x6a; 32];
    assert!(!node.verify_item_dispute(local, &honest_row).unwrap());
    assert!(node.verify_item_dispute(local, &later_fault).unwrap());
    assert!(node.verdict(bad, 0).is_none());
    assert!(node.verdict(bad, second).is_none());
    assert_eq!(journal(&node), recorded_end);

    // Restart: the saved proof is confirmed by the same verifier before the
    // verdict, exclusion and relay return. A saved claim at a row the
    // verifier reproduces waits and installs nothing.
    assert!(matches!(
        replay_block(&mut node, bad, Some(honest_row.clone())),
        Err(Failure::Pending)
    ));
    assert!(!node.staged(bad) && !node.excluded(bad));
    assert!(node.verdict(bad, 0).is_none() && node.evidence().next().is_none());
    replay_block(&mut node, bad, Some(sampled.proof.clone())).unwrap();
    assert!(node.excluded(bad));
    let restored = node.verdict(bad, first).unwrap();
    assert!(restored.upheld && restored.local && restored.proof == sampled.proof);
    assert_eq!(
        node.evidence().collect::<Vec<_>>(),
        [sampled.proof.as_slice()]
    );
    assert_eq!(node.read(Select::Head).unwrap().at().block_id, good);

    // A second node with the same history and the valid landing.
    let other = Temp::new();
    let (mut fresh, fresh_active, _) = activated_with(&other, Some(&recorded));
    with_tokenizer(&mut fresh);
    assert_eq!(fresh_active, active);
    assert_eq!(fresh.stage(enrollment).unwrap(), enrolled);
    assert_eq!(
        advance(&mut fresh, enrolled, trial.heights.b - 1, 1),
        parent
    );
    assert_eq!(fresh.stage(honest).unwrap(), good);
    fresh.follow([]).unwrap();
    let published = fresh.tip().ledger.state().clone();
    let target_state = fresh.nodes[&good].state.ledger.state().clone();

    // The relayed proof waits while its target is not installed: no
    // verdict, charge or record.
    let relayed = node.evidence().next().unwrap().to_vec();
    let before = journal(&fresh);
    assert!(matches!(
        fresh.follow([(ORIGIN, relayed.as_slice())]),
        Err(Failure::Pending)
    ));
    assert!(fresh.verdict(bad, first).is_none());
    assert!(matches!(
        fresh.dispute_usage(ORIGIN, bad),
        Err(Failure::NotFound)
    ));
    assert_eq!(journal(&fresh), before);

    // A peer's complaint about the valid row at the same position is
    // judged by the two-job verifier: item-correct, charged the pair's work
    // once, journaled and not relayed.
    let complaint = node.nodes[&good]
        .panel
        .as_ref()
        .unwrap()
        .proof(good, first)
        .unwrap();
    let usage = fresh.dispute_usage(PEER, good).unwrap();
    fresh.follow([(PEER, complaint.as_slice())]).unwrap();
    let correct = fresh.verdict(good, first).unwrap();
    assert!(!correct.upheld && !correct.local && correct.proof == complaint);
    assert_eq!(Reason::of(correct.upheld).as_str(), "item-correct");
    let charged = fresh.dispute_usage(PEER, good).unwrap();
    assert_eq!(charged.peer - usage.peer, work(&fresh, good, first));
    assert_eq!(charged.target - usage.target, work(&fresh, good, first));
    assert_eq!(journal(&fresh), before + 1);
    fresh.follow([(PEER, complaint.as_slice())]).unwrap();
    assert_eq!(fresh.dispute_usage(PEER, good).unwrap(), charged);
    assert_eq!(journal(&fresh), before + 1);
    assert!(fresh.evidence().next().is_none());

    // Once installed, the second node's own sample proves the same bytes,
    // and the relayed copy is answered from that verdict without a charge.
    assert!(matches!(
        fresh.stage(bad_input),
        Err(Failure::Mismatch(id)) if id == bad
    ));
    let own = fresh.verdict(bad, first).unwrap();
    assert!(own.upheld && own.local && own.proof == relayed);
    let zero = fresh.dispute_usage(ORIGIN, bad).unwrap();
    let before = journal(&fresh);
    fresh.follow([(ORIGIN, relayed.as_slice())]).unwrap();
    assert_eq!(fresh.dispute_usage(ORIGIN, bad).unwrap(), zero);
    assert_eq!(journal(&fresh), before);

    // A peer's complaint about the later fault, which neither sample
    // reached, is judged there: item-mismatch, charged, journaled and
    // relayed beside the sampled proof.
    let usage = fresh.dispute_usage(PEER, bad).unwrap();
    fresh.follow([(PEER, later_fault.as_slice())]).unwrap();
    let upheld = fresh.verdict(bad, second).unwrap().clone();
    assert!(upheld.upheld && !upheld.local && upheld.proof == later_fault);
    let charged = fresh.dispute_usage(PEER, bad).unwrap();
    assert_eq!(charged.peer - usage.peer, work(&fresh, bad, second));
    assert_eq!(journal(&fresh), before + 1);
    let mut offered: Vec<_> = fresh.evidence().collect();
    offered.sort_unstable();
    let mut expected = [relayed.as_slice(), later_fault.as_slice()];
    expected.sort_unstable();
    assert_eq!(offered, expected);

    // Restart of the judged record: it is recomputed before it is trusted.
    // A record denying the fault waits.
    fresh.verdicts.remove(&(bad, second));
    let mut denied = upheld.clone();
    denied.upheld = false;
    assert!(matches!(
        replay_verdict(&mut fresh, bad, denied),
        Err(Failure::Pending)
    ));
    assert!(fresh.verdict(bad, second).is_none());
    replay_verdict(&mut fresh, bad, upheld).unwrap();
    assert!(fresh.verdict(bad, second).unwrap().upheld);

    // No payment: the reporter has no account, and neither the published
    // state nor the valid target's settled state changed.
    assert_eq!(fresh.read(Select::Head).unwrap().at().block_id, good);
    assert_eq!(fresh.tip().ledger.state(), &published);
    let target = &fresh.nodes[&good].state.ledger;
    assert_eq!(target.state(), &target_state);
    assert!(target.ledger().account(PEER).unwrap().is_none());
}
