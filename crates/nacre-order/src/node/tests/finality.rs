//! An operator's explicit choice after a finality stop, live and on replay.

use super::*;
use crate::Conflict;
use crate::node::archive::{CommitPhase, Recovery};

/// A selected history pinned at 1 by 25 blocks, then a 26-block superior
/// history from genesis that contradicts the pin.
struct Stopped {
    dir: Temp,
    node: Node,
    genesis: Hash,
    selected: Hash,
    candidate: Hash,
    pin: (u64, Hash),
}

fn stopped() -> Stopped {
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let selected = advance(&mut node, genesis, 25, 1);
    node.follow([]).unwrap();
    let pin = node.checkpoint();
    assert_eq!(pin.0, 1);
    let candidate = advance(&mut node, genesis, 26, 2);
    assert!(matches!(
        node.follow([]),
        Err(Failure::Conflict(Conflict::SuperiorHistory { candidate: id, .. })) if id == candidate
    ));
    Stopped {
        dir,
        node,
        genesis,
        selected,
        candidate,
        pin,
    }
}

fn history(node: &Node, tip: Hash) -> Vec<Hash> {
    let order = node.prefix(tip).unwrap();
    (1..=order.height())
        .map(|height| order.id_at(height).unwrap())
        .collect()
}

#[test]
fn review_names_both_histories_and_refuses_a_stale_choice() {
    let _work = crate::work::test_work();
    let Stopped {
        dir: _dir,
        mut node,
        genesis,
        selected,
        candidate,
        pin,
    } = stopped();
    let choice = node.finality_choice().unwrap().unwrap();
    assert_eq!(Some(choice.conflict), node.finality_conflict().unwrap());
    assert_eq!(choice.conflict.common_ancestor.block_id, genesis);
    assert_eq!(choice.finalized.height, pin.0);
    assert_eq!(choice.finalized.block_id, pin.1);
    assert_eq!(choice.selected.tip.block_id, selected);
    assert_eq!((choice.selected.blocks, choice.selected.pinned), (25, 1));
    assert_eq!(choice.alternative.tip.block_id, candidate);
    assert_eq!(
        (choice.alternative.blocks, choice.alternative.pinned),
        (26, 0)
    );
    assert!(choice.alternative.chainwork > choice.selected.chainwork);
    assert_eq!(choice.selected.chainwork, node.tip().chainwork);

    // A review of another stop is refused without a journal record.
    let records = node.archive.last_record().unwrap();
    let mut stale = choice;
    stale.alternative.blocks += 1;
    for history in [History::Selected, History::Alternative] {
        assert!(matches!(
            node.choose_history(&stale, history),
            Err(Failure::WrongBranch)
        ));
    }
    assert_eq!(node.archive.last_record().unwrap(), records);
    assert_eq!(node.finality_choice().unwrap(), Some(choice));
}

#[test]
fn keeping_the_selected_history_declines_the_alternative_for_good() {
    let _work = crate::work::test_work();
    let Stopped {
        dir,
        mut node,
        selected,
        candidate,
        pin,
        ..
    } = stopped();
    let choice = node.finality_choice().unwrap().unwrap();
    let records = node.archive.last_record().unwrap();
    let switch = node.choose_history(&choice, History::Selected).unwrap();
    assert!(switch.detach.is_empty() && switch.attach.is_empty());
    // Only the recovery record: the publication did not change.
    assert_eq!(node.archive.last_record().unwrap(), records + 1);
    assert_eq!(node.conflict(), None);
    assert_eq!(node.finality_choice().unwrap(), None);
    assert_eq!(node.read(Select::Head).unwrap().at().block_id, selected);
    assert_eq!(node.checkpoint(), pin);
    for id in history(&node, candidate) {
        assert!(node.excluded(id) && node.staged(id));
    }
    assert!(!node.excluded(selected));

    // The declined history never returns, however it grows. The kept one
    // advances and pins as usual.
    let longer = ordinary(&node, candidate, 2, &[]).unwrap();
    assert!(matches!(node.stage(longer), Err(Failure::Mismatch(_))));
    let next = advance(&mut node, selected, 26, 1);
    node.follow([]).unwrap();
    assert_eq!(node.read(Select::Head).unwrap().at().block_id, next);
    assert_eq!(node.checkpoint().0, 2);
    assert!(matches!(
        node.choose_history(&choice, History::Selected),
        Err(Failure::NotFound)
    ));
    let pinned = node.checkpoint();
    drop(node);

    let node = dir.current_node();
    assert_eq!(node.conflict(), None);
    assert_eq!(node.read(Select::Head).unwrap().at().block_id, next);
    assert_eq!(node.checkpoint(), pinned);
    assert!(node.excluded(candidate));
}

/// Two staged histories beat the pinned one and diverge before its
/// pin. Keeping the selected history against the stronger one resolves that
/// stop, and the other is a new stop. The choice still succeeds, so a start
/// that applies it goes on stopped on the other history.
#[test]
fn a_second_contradicting_history_is_a_new_stop_after_the_choice() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let selected = advance(&mut node, genesis, 25, 1);
    node.follow([]).unwrap();
    let pin = node.checkpoint();
    let other = advance(&mut node, genesis, 26, 3);
    let stronger = advance(&mut node, genesis, 27, 2);
    assert!(matches!(
        node.follow([]),
        Err(Failure::Conflict(Conflict::SuperiorHistory { candidate, .. })) if candidate == stronger
    ));
    let choice = node.finality_choice().unwrap().unwrap();
    assert_eq!(choice.alternative.tip.block_id, stronger);
    let records = node.archive.last_record().unwrap();

    let switch = node.choose_history(&choice, History::Selected).unwrap();
    assert!(switch.detach.is_empty() && switch.attach.is_empty());
    // The recovery record, then the new stop.
    assert_eq!(node.archive.last_record().unwrap(), records + 2);
    assert!(matches!(
        node.conflict(),
        Some(Conflict::SuperiorHistory { candidate, .. }) if candidate == other
    ));
    let next = node.finality_choice().unwrap().unwrap();
    assert_eq!(next.selected.tip.block_id, selected);
    assert_eq!(next.alternative.tip.block_id, other);
    assert_eq!(next.finalized.block_id, pin.1);
    assert_eq!(node.checkpoint(), pin);
    assert!(node.excluded(stronger) && !node.excluded(other));
    drop(node);

    let mut node = dir.current_node();
    assert_eq!(node.finality_choice().unwrap(), Some(next));
    assert_eq!(node.archive.last_record().unwrap(), records + 2);
    // The new stop takes its own choice.
    node.choose_history(&next, History::Selected).unwrap();
    assert_eq!(node.conflict(), None);
    assert_eq!(node.read(Select::Head).unwrap().at().block_id, selected);
    assert!(node.excluded(other));
}

#[test]
fn choosing_the_alternative_reverses_the_pinned_blocks_after_restart() {
    let _work = crate::work::test_work();
    let Stopped {
        dir,
        mut node,
        genesis,
        selected,
        candidate,
        ..
    } = stopped();
    let old = history(&node, selected);
    let new = history(&node, candidate);
    let choice = node.finality_choice().unwrap().unwrap();
    let records = node.archive.last_record().unwrap();
    let switch = node.choose_history(&choice, History::Alternative).unwrap();
    assert_eq!(switch.common_height, 0);
    assert_eq!(switch.detach, old.iter().rev().copied().collect::<Vec<_>>());
    assert_eq!(switch.attach, new);
    // The recovery record, then the new Head.
    assert_eq!(node.archive.last_record().unwrap(), records + 2);
    assert_eq!(node.conflict(), None);
    let head = node.read(Select::Head).unwrap();
    assert_eq!(head.at().block_id, candidate);
    assert_eq!(head.ancestor(0).unwrap().block_id, genesis);
    assert_eq!(node.checkpoint(), (2, new[1]));
    for id in &old {
        assert!(node.excluded(*id));
    }
    let longer = ordinary(&node, selected, 1, &[]).unwrap();
    assert!(matches!(node.stage(longer), Err(Failure::Mismatch(_))));
    drop(node);

    let node = dir.current_node();
    assert_eq!(node.conflict(), None);
    assert_eq!(node.read(Select::Head).unwrap().at().block_id, candidate);
    assert_eq!(node.checkpoint(), (2, new[1]));
    assert!(node.excluded(old[0]));
    assert!(!node.excluded(candidate));
    assert_eq!(node.archive.last_record().unwrap(), records + 2);
}

#[test]
fn a_recovery_without_its_head_replays_and_publishes_on_open() {
    let _work = crate::work::test_work();
    let Stopped {
        dir,
        mut node,
        genesis,
        candidate,
        selected,
        ..
    } = stopped();
    let records = node.archive.last_record().unwrap();
    // The process ends after the recovery record, before the new Head.
    let declined = history(&node, selected)[0];
    let source = node.env.capacity_source.clone();
    node.archive
        .recover(
            Recovery {
                pin: (0, genesis),
                declined,
            },
            source.as_ref(),
        )
        .unwrap();
    drop(node);

    let node = dir.current_node();
    assert_eq!(node.conflict(), None);
    assert_eq!(node.read(Select::Head).unwrap().at().block_id, candidate);
    assert!(node.excluded(selected));
    assert_eq!(node.archive.last_record().unwrap(), records + 2);
}

#[test]
fn an_interrupted_recovery_record_leaves_the_stop() {
    let _work = crate::work::test_work();
    let Stopped {
        dir,
        mut node,
        selected,
        candidate,
        ..
    } = stopped();
    let choice = node.finality_choice().unwrap().unwrap();
    node.archive.interrupt_at(CommitPhase::FileSync);
    assert!(node.choose_history(&choice, History::Alternative).is_err());
    assert!(node.conflict().is_some());
    assert!(!node.excluded(selected));
    drop(node);

    let mut node = dir.current_node();
    let conflict = node.conflict().expect("the stop survives");
    assert!(matches!(conflict, Conflict::SuperiorHistory { candidate: id, .. } if id == candidate));
    assert_eq!(node.finality_choice().unwrap(), Some(choice));
    node.choose_history(&choice, History::Alternative).unwrap();
    assert_eq!(node.read(Select::Head).unwrap().at().block_id, candidate);
}

#[test]
fn a_recovery_record_without_a_stop_is_refused_on_replay() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let tip = advance(&mut node, genesis, 2, 1);
    node.follow([]).unwrap();
    let source = node.env.capacity_source.clone();
    node.archive
        .recover(
            Recovery {
                pin: (0, genesis),
                declined: tip,
            },
            source.as_ref(),
        )
        .unwrap();
    drop(node);
    let table = ParameterTable::private_tiny();
    assert!(
        Coordinator::fixture(
            &dir.0,
            &tiny_genesis::genesis(&table).genesis,
            &table,
            Source,
            vec![]
        )
        .is_err()
    );
}
