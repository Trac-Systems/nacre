mod fork_repair {
    use super::super::*;
    use crate::Conflict;

    const FUNDS: u128 = 250_000_000;

    struct Fault {
        parent: Hash,
        prefix: Vec<BlockInput>,
        bad: BlockInput,
        proof: Vec<u8>,
        height: u64,
        target: Hash,
    }

    fn fault() -> &'static Fault {
        static CASE: OnceLock<Fault> = OnceLock::new();
        CASE.get_or_init(|| {
            let dir = Temp::new();
            let mut node = dir.node();
            node.env.capacity_source = single_volume_capacity(&dir.0);
            let genesis = parent_id(&node);
            let funded = advance(&mut node, genesis, 1, 1);
            let setup = signed_at(net(), 2, 0, &tiny_genesis::mining_grant_action(tiny_genesis::FIRST_SCORE_BOND));
            let grant_parent = node
                .stage(ordinary(&node, funded, 1, &[setup]).unwrap())
                .unwrap();
            let (grant, _) = grant(&node.nodes[&grant_parent].state);

            let scored = input(Stage::MainOne, traces().height(Stage::MainOne), None);
            let raw = scored.payloads.first_key_value().unwrap().1;
            let edit =
                nacre_edit::EditPayload::decode(raw, &node.nodes[&grant_parent].state.rules.limits)
                    .unwrap();
            let deadline = node
                .prefix(grant_parent)
                .unwrap()
                .opening()
                .unwrap()
                .0
                .heights
                .b;
            let (registered, training) =
                tiny_genesis::register_for(&mut node, grant_parent, &key(), &edit, None, None);
            let parent = advance(&mut node, registered, deadline - 1, 1);
            let order = node.prefix(parent).unwrap();
            let prefix = (1..=order.height())
                .map(|h| node.inputs.load(&order.id_at(h).unwrap()).unwrap())
                .collect();
            let bad = tiny_genesis::score_block(&node, parent, &training, &key(), SENDER, Some(grant), true);
            let (header, proof) = tiny_genesis::item_evidence(&node, parent, &bad);
            assert_eq!(header.bond, tiny_genesis::FIRST_SCORE_BOND);
            Fault {
                parent,
                prefix,
                bad,
                proof,
                height: header.height,
                target: header.id(),
            }
        })
    }

    fn grant(snapshot: &Snapshot<Fixture>) -> (Hash, u128) {
        let grant = snapshot
            .ledger
            .ledger()
            .mining_grant(SENDER)
            .unwrap()
            .unwrap();
        (grant.id, grant.free)
    }

    fn fork(dir: &Temp) -> Node {
        let mut node = dir.node();
        node.env.capacity_source = single_volume_capacity(&dir.0);
        node.mode = Check::MissFirst;
        for input in &fault().prefix {
            node.stage(input.clone()).unwrap();
        }
        node
    }

    fn same_snapshot(a: &Snapshot<Fixture>, b: &Snapshot<Fixture>) {
        assert_eq!(a.release, b.release);
        assert_eq!(a.ledger.state(), b.ledger.state());
        assert_eq!(a.ledger.improvements(), b.ledger.improvements());
        assert_eq!(a.receipts, b.receipts);
        assert_eq!(a.wallet_events, b.wallet_events);
        assert_eq!(a.chainwork, b.chainwork);
        assert_eq!(a.score_work, b.score_work);
        assert_eq!(a.rules.table.hash(), b.rules.table.hash());
        assert_eq!(a.exams.active().pins(), b.exams.active().pins());
        assert_eq!(a.live_registrations, b.live_registrations);
        assert_eq!(a.registered, b.registered);
        assert!(
            a.openings
                .iter()
                .map(|(id, o)| (id, o.height, o.index, &o.tx))
                .eq(b
                    .openings
                    .iter()
                    .map(|(id, o)| (id, o.height, o.index, &o.tx)))
        );
        assert_eq!(a.capacity, b.capacity);
        assert_eq!(a.budget.points, b.budget.points);
        assert_eq!(a.budget.live_budget, b.budget.live_budget);
        assert_eq!(a.budget.landing_budget, b.budget.landing_budget);
        assert_eq!(a.delivery, b.delivery);
        assert_eq!(a.delivery_mode, b.delivery_mode);
        assert_eq!(a.parent_delivery, b.parent_delivery);
        assert_eq!(a.services, b.services);
        assert_eq!(a.last_structure, b.last_structure);
        assert_eq!(a.writes, b.writes);
        assert_eq!(a.reads, b.reads);
        assert_eq!(a.operation_delivery, b.operation_delivery);
        assert_eq!(
            a.upgrades.outcome().difficulty(),
            b.upgrades.outcome().difficulty()
        );
        assert_eq!(
            a.upgrades.outcome().recorded(),
            b.upgrades.outcome().recorded()
        );
        assert!(a.windows.keys().eq(b.windows.keys()));
        for (&height, window) in &a.windows {
            let other = &b.windows[&height];
            assert_eq!(window.attempt, other.attempt);
            assert_eq!(window.snapshot.root(), other.snapshot.root());
            assert_eq!(window.started, other.started);
            assert_eq!(
                window.outcome().map(|t| t.plan()),
                other.outcome().map(|t| t.plan())
            );
            let exam = ExamTrial {
                anchor: window.attempt.anchor,
                start: height,
                trial: window.attempt.trial,
                draw_height: height
                    + a.rules.order.get("RegisterBlocks")
                    + a.rules.order.exam_delay(),
            };
            assert_eq!(
                a.trial_exams
                    .get(&height)
                    .and_then(|history| history.view(exam))
                    .map(|view| view.view().hash()),
                b.trial_exams
                    .get(&height)
                    .and_then(|history| history.view(exam))
                    .map(|view| view.view().hash())
            );
        }
    }

    #[test]
    fn losing_filing_reverses_collection_and_keeps_proof() {
        let _work = crate::work::test_work();
        let _funds = fixture_funds(FUNDS);
        let (archive, clean) = (Temp::new(), Temp::new());
        let case = fault();
        let mut node = fork(&archive);
        assert_eq!(node.stage(case.bad.clone()).unwrap(), case.target);
        let descendant = advance(&mut node, case.target, case.height + 1, 1);
        let stale = ordinary(&node, descendant, 1, &[]).unwrap();
        node.follow([]).unwrap();
        assert_eq!(parent_id(&node), descendant);

        let mut action = vec![55];
        action.extend_from_slice(&case.proof);
        let filing = signed_at(net(), case.height, 1, &action);
        let paid = node
            .stage(ordinary(&node, case.parent, 2, &[filing]).unwrap())
            .unwrap();
        let undo = node.follow([]).unwrap();
        assert_eq!(undo.detach, [descendant, case.target]);
        assert_eq!(undo.attach, [paid]);
        let paid_snapshot = node.tip();
        let reporter = LedgerKey::ImmatureCredit {
            unlock: case.height
                + u64::try_from(node.nodes[&paid].state.rules.order.value(7, "Maturity")).unwrap(),
            account: SENDER,
        };
        assert_eq!(paid_snapshot.receipts[0].outcome, Outcome::Success);
        assert_eq!(grant(&paid_snapshot).1, 0);
        assert!(
            paid_snapshot
                .ledger
                .ledger()
                .get(&reporter)
                .unwrap()
                .is_some()
        );

        let winner = advance(&mut node, case.parent, case.height + 1, 3);
        let pin_before = node.checkpoint();
        let switch = node.follow([]).unwrap();
        assert_eq!(switch.detach, [paid]);
        assert_eq!(switch.attach.last(), Some(&winner));
        assert_eq!(node.checkpoint(), pin_before);
        assert!(node.tip().ledger.ledger().get(&reporter).unwrap().is_none());
        let mut clean = fork(&clean);
        for id in switch.attach {
            clean.stage(node.inputs.load(&id).unwrap()).unwrap();
        }
        clean.follow([]).unwrap();
        same_snapshot(&node.tip(), &clean.tip());
        assert_eq!(grant(&node.tip()), grant(&node.nodes[&case.parent].state));
        assert_eq!(node.checkpoint(), clean.checkpoint());
        assert_eq!(node.evidence().collect::<Vec<_>>(), [case.proof.as_slice()]);
        assert!(matches!(node.stage(stale), Err(Failure::Mismatch(_))));
        drop(node);

        let node = archive.node();
        same_snapshot(&node.tip(), &clean.tip());
        assert!(node.excluded(case.target));
        assert!(node.excluded(descendant));
        assert_eq!(node.evidence().collect::<Vec<_>>(), [case.proof.as_slice()]);
        assert_eq!(paid_snapshot.receipts[0].outcome, Outcome::Success);
    }

    #[test]
    fn queue_drains_through_the_last_descendant_even_when_proof_sync_waits() {
        let _work = crate::work::test_work();
        let _funds = fixture_funds(FUNDS);
        let case = fault();
        for depth in [23, 24, 25] {
            let dir = Temp::new();
            let mut node = fork(&dir);
            node.stage(case.bad.clone()).unwrap();
            let tip = advance(&mut node, case.target, case.height + depth, 1);
            if depth == 25 {
                node.follow([]).unwrap();
                let pin = node.checkpoint();
                assert_eq!(pin.0, case.height + 1);
                let conflict = Conflict::ProvenError {
                    height: case.height,
                    block_id: case.target,
                };
                assert!(matches!(
                    node.follow([([3; 32], case.proof.as_slice())]),
                    Err(Failure::Conflict(found)) if found == conflict
                ));
                assert_eq!(node.checkpoint(), pin);
                assert_eq!(parent_id(&node), tip);
                let expected = node.finality_conflict().unwrap().unwrap();
                assert_eq!(expected.alternative.block_id, case.parent);
                assert_eq!(expected.common_ancestor, expected.alternative);
                assert_eq!(expected.fault.unwrap().block_id, case.target);
                drop(node);
                let reopened = dir.node();
                assert_eq!(reopened.conflict(), Some(conflict));
                assert_eq!(reopened.checkpoint(), pin);
                let status = reopened.read_status().unwrap();
                assert_eq!(status.snapshot().head.block_id, tip);
                assert_eq!(status.at(), expected.alternative);
                assert_eq!(reopened.finality_conflict().unwrap(), Some(expected));
                assert!(reopened.staged(tip));
                assert_eq!(
                    reopened.evidence().collect::<Vec<_>>(),
                    [case.proof.as_slice()]
                );
                continue;
            }

            let before = node.prefix(tip).unwrap().id_at(case.height + 23).unwrap();
            node.switch(before, None).unwrap();
            assert_eq!(node.checkpoint(), (case.height - 1, case.parent));
            let mut bad_path = case.proof.clone();
            *bad_path.last_mut().unwrap() ^= 1;
            if depth == 24 {
                node.archive.interrupt_at(archive::CommitPhase::FileSync);
                assert!(matches!(
                    node.follow([([3; 32], case.proof.as_slice())]),
                    Err(Failure::Pending)
                ));
            } else {
                assert!(
                    node.follow([
                        ([2; 32], bad_path.as_slice()),
                        ([3; 32], case.proof.as_slice())
                    ])
                    .is_err()
                );
            }
            node.follow([]).unwrap();
            assert_eq!(parent_id(&node), case.parent);
            assert_eq!(node.checkpoint(), (case.height - 1, case.parent));
            assert!(node.excluded(tip));
            assert_eq!(node.finality_conflict().unwrap(), None);
            assert_eq!(node.evidence().collect::<Vec<_>>(), [case.proof.as_slice()]);
        }
    }

    /// After a proven error at or below the pin only the verified
    /// prefix is a checked history. Choosing it lowers the pin below the
    /// fault, and a replacement at the fault height can then be followed.
    #[test]
    fn proven_error_recovery_keeps_only_the_verified_prefix() {
        use crate::node::History;

        let _work = crate::work::test_work();
        let _funds = fixture_funds(FUNDS);
        let case = fault();
        let dir = Temp::new();
        let mut node = fork(&dir);
        node.stage(case.bad.clone()).unwrap();
        let tip = advance(&mut node, case.target, case.height + 25, 1);
        node.follow([]).unwrap();
        let pin = node.checkpoint();
        assert!(matches!(
            node.follow([([3; 32], case.proof.as_slice())]),
            Err(Failure::Conflict(Conflict::ProvenError { .. }))
        ));
        let choice = node.finality_choice().unwrap().unwrap();
        assert_eq!(choice.conflict.fault.unwrap().block_id, case.target);
        assert_eq!(choice.selected.tip.block_id, tip);
        assert_eq!(choice.selected.blocks, 26);
        assert_eq!(choice.selected.pinned, pin.0 - (case.height - 1));
        assert_eq!(choice.alternative.tip.block_id, case.parent);
        assert_eq!(choice.alternative.blocks, 0);
        assert_eq!((choice.finalized.height, choice.finalized.block_id), pin);

        let records = node.archive.last_record().unwrap();
        assert!(matches!(
            node.choose_history(&choice, History::Selected),
            Err(Failure::Unverified)
        ));
        assert_eq!(node.archive.last_record().unwrap(), records);
        assert!(node.conflict().is_some());
        let switch = node.choose_history(&choice, History::Alternative).unwrap();
        assert_eq!(switch.detach.first(), Some(&tip));
        assert_eq!(switch.detach.last(), Some(&case.target));
        assert!(switch.attach.is_empty());
        assert_eq!(parent_id(&node), case.parent);
        assert_eq!(node.checkpoint(), (case.height - 1, case.parent));
        assert!(node.excluded(tip));
        let winner = advance(&mut node, case.parent, case.height + 1, 3);
        node.follow([]).unwrap();
        assert_eq!(parent_id(&node), winner);
        drop(node);

        let node = dir.node();
        assert_eq!(node.conflict(), None);
        assert_eq!(parent_id(&node), winner);
        assert_eq!(node.checkpoint(), (case.height - 1, case.parent));
        assert!(node.excluded(case.target));
        assert_eq!(node.evidence().collect::<Vec<_>>(), [case.proof.as_slice()]);
    }

    /// The terminal reviews a proven error on a read-only
    /// replay, which rolls the excluded publication back to the fault's
    /// published parent. The review still names the stopped publication,
    /// its pin and the verified prefix, exactly as the writable start that
    /// applies the recorded choice does.
    #[test]
    fn read_only_review_of_a_proven_error_matches_the_writable_start() {
        let _work = crate::work::test_work();
        let _funds = fixture_funds(FUNDS);
        let case = fault();
        let dir = Temp::new();
        let mut node = fork(&dir);
        node.follow([]).unwrap();
        assert_eq!(parent_id(&node), case.parent);
        node.stage(case.bad.clone()).unwrap();
        let tip = advance(&mut node, case.target, case.height + 25, 1);
        node.follow([]).unwrap();
        let pin = node.checkpoint();
        assert!(pin.0 >= case.height);
        assert!(matches!(
            node.follow([([3; 32], case.proof.as_slice())]),
            Err(Failure::Conflict(Conflict::ProvenError { .. }))
        ));
        let expected = node.finality_choice().unwrap().unwrap();
        assert_eq!(expected.selected.tip.block_id, tip);
        assert_eq!(expected.alternative.tip.block_id, case.parent);
        assert_eq!((expected.finalized.height, expected.finalized.block_id), pin);
        drop(node);

        let scratch = Temp::new();
        let inspected = Coordinator::<Source, Fixture>::fixture_with_access(
            &dir.0,
            &traces().genesis().unwrap(),
            &ParameterTable::private_tiny(),
            Source,
            vec![],
            ArchiveAccess::Inspect {
                scratch: &scratch.0,
                reads: &mut crate::node::InspectionReadBudget::with_bytes(u64::MAX),
            },
        )
        .unwrap();
        // The read-only view itself withdraws the disproven suffix.
        assert_eq!(parent_id(&inspected), case.parent);
        assert_eq!(inspected.finality_choice().unwrap(), Some(expected));
        drop(inspected);

        let node = dir.node();
        assert_eq!(node.finality_choice().unwrap(), Some(expected));
    }

    #[test]
    fn only_the_best_eligible_history_can_conflict_with_the_pin() {
        let _work = crate::work::test_work();
        let dir = Temp::new();
        let mut node = dir.node();
        node.env.capacity_source = single_volume_capacity(&dir.0);
        let genesis = parent_id(&node);
        let current = advance(&mut node, genesis, 25, 1);
        let pin = node.prefix(current).unwrap().id_at(1).unwrap();
        let outside = advance(&mut node, genesis, 26, 2);
        let winner = advance(&mut node, current, 27, 1);
        let stopped = advance(&mut node, outside, 28, 2);
        let history = |id| node.prefix(id).unwrap();
        let selected = || {
            let mut selected = history(current);
            assert_eq!(selected.advance_checkpoint().unwrap(), 1);
            selected
        };
        let mut stopped = history(stopped);
        stopped.advance_checkpoint().unwrap();
        assert!(stopped.invalidate(1, stopped.id_at(1).unwrap()).is_err());
        let (outside, winner) = (history(outside), history(winner));
        for candidates in [[&outside, &stopped, &winner], [&winner, &stopped, &outside]] {
            let mut log = selected();
            assert!(log.select(candidates).unwrap().is_some());
            assert_eq!(log.tip_id(), winner.tip_id());
            assert_eq!((log.pinned_height(), log.id_at(1)), (1, Some(pin)));
        }
        let mut log = selected();
        assert!(log.select([&outside]).is_err());
        assert_eq!(
            log.conflict(),
            Some(Conflict::SuperiorHistory {
                checkpoint: pin,
                candidate: outside.tip_id(),
                common_height: 0
            })
        );
        assert_eq!(log.tip_id(), current);
    }

    #[test]
    fn decisive_observation_rolls_back_raise_cut_and_registry_switch() {
        use nacre_rules::{
            capacity::{CapacityParameters, Delivery, ParentDelivery},
            outcome::{CheckedHeight, Difficulty, Observation, Plan, Price, Registry},
        };

        let mut families = Registry::launch().families().to_vec();
        families.iter_mut().for_each(|f| f.enabled = f.id == 0);
        let registry = Registry::new(families.clone()).unwrap();
        families[1].enabled = true;
        let successor = Registry::new(families).unwrap();
        let config = nacre_model::Config::nacre();
        let params = CapacityParameters::default();
        let parent = ParentDelivery {
            panel: config.worst_panel_work().unwrap(),
            service: config.service_work().unwrap(),
            coefficients: 1,
            test: 0,
            job: 0,
        };
        let price = |k| Price::new(&config, parent.service, 65_536, params.score_unit, k).unwrap();
        let initial = Difficulty::new(Plan::new(&registry, 2, vec![0; 32]).unwrap(), 433);
        let prior = initial.update(&registry, 456, &[], &price(3)).unwrap();
        let prior = prior.update(&registry, 600, &[], &price(4)).unwrap();

        // Simulated checked observations. Height 720 is the second
        // window's 96th qualifying height only on the excluded branch.
        let observation = Observation {
            id: 0,
            level: 0,
            first_jobs: std::array::from_fn(|i| i < 12),
        };
        let records = |decisive| {
            (433..=720)
                .map(|height| CheckedHeight {
                    height,
                    regular_baseline: if (433..=528).contains(&height)
                        || (577..=671).contains(&height)
                        || decisive && height == 720
                    {
                        vec![observation]
                    } else {
                        vec![]
                    },
                })
                .collect::<Vec<_>>()
        };
        let common = || {
            let mut capacity = CapacityController::new(params).unwrap();
            for h in 1..720 {
                let delivery = Delivery {
                    score_work: if h <= 576 { u128::MAX } else { 0 },
                    ..Delivery::default()
                };
                let _undo = capacity.check_height(parent, h, delivery).unwrap();
            }
            capacity
        };
        let connect = |capacity: &mut CapacityController, decisive| {
            let mut undo = Vec::new();
            for height in 720..=744 {
                undo.push(
                    capacity
                        .check_height(parent, height, Delivery::default())
                        .unwrap(),
                );
            }
            let close = prior
                .update(
                    &registry,
                    744,
                    &records(decisive),
                    &price(capacity.exponents().score),
                )
                .unwrap();
            let next = close.successor(&registry, &successor, true, 745).unwrap();
            undo.push(
                capacity
                    .check_height(parent, 745, Delivery::default())
                    .unwrap(),
            );
            (close, next, undo)
        };
        let mut capacity = common();
        assert_eq!(capacity.exponents().score, 4);
        let (raised, switched, undo) = connect(&mut capacity, true);
        assert_eq!(capacity.exponents().score, 3);
        assert_eq!(raised.plan().levels()[0], 1);
        assert_eq!(
            (switched.plan().levels()[0], switched.plan().scale()),
            (1, 0)
        );
        for step in undo.into_iter().rev() {
            capacity.undo(step).unwrap();
        }
        assert_eq!(capacity, common());

        let mut clean = common();
        let (close, switched, _) = connect(&mut capacity, false);
        let (expected_close, expected_switch, _) = connect(&mut clean, false);
        assert_eq!(capacity, clean);
        assert_eq!(close, expected_close);
        assert_eq!(switched, expected_switch);
        assert_eq!(
            (close.plan().levels()[0], switched.plan().levels()[0]),
            (0, 0)
        );
        assert_eq!(
            (switched.comparable_since(), switched.plan().scale()),
            (745, 0)
        );
    }
}
