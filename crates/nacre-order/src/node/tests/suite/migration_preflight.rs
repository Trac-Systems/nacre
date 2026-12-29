//! Migration preflight prices the parent's checked policy-1 Plan and the
//! Plan a successful outcome would install. A host replay observation is
//! bound to its checked publication.

use super::super::*;
use crate::node::upgrade::{forward_room, outcome_schedules};
use crate::{BlockVersion, HeaderEnvelope};
use nacre_model::FeedForward;
use nacre_rules::outcome::{Family, Plan, Registry};
use nacre_store::{BudgetLimits, ChargePlan};

fn all_enabled() -> Registry {
    let families = Registry::launch()
        .families()
        .iter()
        .map(|&family| Family {
            enabled: true,
            ..family
        })
        .collect();
    Registry::new(families).unwrap()
}

fn plan(registry: &Registry, scale: u32, level: u8) -> Plan {
    Plan::new(registry, scale, vec![level; registry.families().len()]).unwrap()
}

#[test]
fn outcome_schedules_follow_the_checked_parent_plan() {
    let registry = all_enabled();
    let checked = plan(&registry, 1, 0);
    let scheduled = |plan: &Plan, registry: &Registry| plan.schedule(registry).unwrap();

    // Policy 0 on both sides prices the small panel.
    assert!(matches!(
        outcome_schedules(None, None, None),
        Ok((None, None))
    ));
    // An active parent without its checked Plan waits.
    assert!(matches!(
        outcome_schedules(Some(&registry), None, Some(&registry)),
        Err(Failure::Pending)
    ));
    let launch = Registry::launch();
    assert!(matches!(
        outcome_schedules(Some(&registry), Some((&launch, &plan(&launch, 0, 0))), None),
        Err(Failure::Pending)
    ));
    // Unchanged registry, membership or measurement: the frozen Plan carries.
    let (parent, successor) = outcome_schedules(
        Some(&registry),
        Some((&registry, &checked)),
        Some(&registry),
    )
    .unwrap();
    assert_eq!(parent, Some(scheduled(&checked, &registry)));
    assert_eq!(successor, Some(scheduled(&checked, &registry)));
    assert_ne!(
        parent,
        Some(scheduled(&Plan::initial(&registry), &registry))
    );
    // A first enablement installs the initial Plan.
    let (parent, successor) = outcome_schedules(None, None, Some(&registry)).unwrap();
    assert_eq!(parent, None);
    assert_eq!(
        successor,
        Some(scheduled(&Plan::initial(&registry), &registry))
    );
    // A registry change keeps levels by ID at scale zero.
    let mut fewer = all_enabled().families().to_vec();
    fewer[3].enabled = false;
    let fewer = Registry::new(fewer).unwrap();
    let raised = plan(&fewer, 2, 1);
    let (parent, successor) =
        outcome_schedules(Some(&fewer), Some((&fewer, &raised)), Some(&registry)).unwrap();
    assert_eq!(parent, Some(scheduled(&raised, &fewer)));
    let carried = raised.successor(&fewer, &registry, true).unwrap();
    assert_eq!((carried.scale(), carried.levels()), (0, &[1; 32][..]));
    assert_eq!(successor, Some(scheduled(&carried, &registry)));
    // Policy 1 to none is not a successor schedule.
    let (_, successor) =
        outcome_schedules(Some(&registry), Some((&registry, &checked)), None).unwrap();
    assert_eq!(successor, None);
}

#[test]
fn active_parent_migration_prices_its_checked_scale() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let node = dir.current_node();
    let parent = node.tip();
    // The widened MoE fixture of the Python preflight probe.
    let old = node
        .env
        .store
        .read_manifest(parent.release.point.model)
        .unwrap();
    let mut config = old.config().clone();
    let FeedForward::Moe { width, .. } = &mut config.layers[config.z].feed_forward else {
        panic!("expected the first MoE block");
    };
    *width = 333_344;
    let candidate = Manifest::zero(config).unwrap();
    let limits = parent
        .rules
        .order
        .capacity()
        .chunk_limits(parent.capacity.exponents());
    let charge = ChargePlan::preflight_migration(
        &old,
        &candidate,
        BudgetLimits {
            positions: limits.positions,
            bytes: limits.bytes,
        },
    )
    .unwrap()
    .charge();
    let positions = charge.positions().unwrap();
    assert_eq!((positions, charge.bytes), (3199, 832_066_560));
    let job = nacre_rules::capacity::work_charge(
        &[
            old.config().worst_panel_work().unwrap(),
            candidate.config().worst_panel_work().unwrap(),
        ],
        positions,
    )
    .unwrap();
    assert_eq!(job, 104_513_417_297_664);

    let registry = all_enabled();
    let room = |checked: &Plan| {
        let (schedule, _) =
            outcome_schedules(Some(&registry), Some((&registry, checked)), Some(&registry))
                .unwrap();
        forward_room(
            &candidate,
            &parent,
            &parent.rules,
            schedule.as_ref(),
            positions,
            charge.bytes,
        )
    };
    // At the initial Plan the migration job fits the remaining forward room.
    let initial = room(&Plan::initial(&registry)).unwrap();
    assert!(job <= initial, "{job} > {initial}");
    // The parent's checked scale-1 Plan leaves no room for the scheduled
    // reserve. Pricing the initial Plan instead would have admitted it.
    assert!(matches!(
        room(&plan(&registry, 1, 0)),
        Err(Failure::Invalid("forward capacity"))
    ));
    // Policy 0 keeps the small panel.
    let small = forward_room(
        &candidate,
        &parent,
        &parent.rules,
        None,
        positions,
        charge.bytes,
    )
    .unwrap();
    assert!(small >= initial);
}

#[test]
fn versioned_replay_observation_is_stale_after_detach_and_return() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let origin = parent_id(&node);
    let a = advance(&mut node, origin, 1, 1);
    node.follow([]).unwrap();
    let payout = [1; 32];
    let input = payment(&node, a, payout, &[]).unwrap();
    let header = BlockHeader::decode_exact(&input.header).unwrap();
    let pin = node.read(Select::Head).unwrap();
    let ledger = pin.ledger().ledger().clone();
    let mining = pin.entry.state.rules.terms.mining;
    // The host's capture (crates/nacre/src/mining.rs). Every observation
    // carries its publication.
    let bound = CandidateObservation::from_versioned_replay(
        &pin,
        None,
        &HeaderEnvelope::new(BlockVersion::Prepared, header.clone()),
        &ledger,
        mining,
        (0, 0),
        None,
    );
    let mode = |node: &Node, replay: &CandidateObservation<'_>| {
        let observation = MiningObservation {
            payout,
            configured: None,
            activity: MiningActivity::Candidate {
                header: &header,
                replay,
            },
        };
        node.mining_status(payout, Some(&observation), None)
            .unwrap()
            .candidate
            .mode
    };
    assert_eq!(mode(&node, &bound), Some(MiningMode::Rowless));

    // Detach A for a longer branch, then publish A again.
    let b = advance(&mut node, origin, 2, 2);
    node.follow([]).unwrap();
    assert_eq!(node.tip().release.block_id, b);
    node.switch(a, None).unwrap();
    assert_eq!(node.tip().release.block_id, a);
    // The parent is A again, but the evidence was replayed on an earlier
    // publication of it.
    assert_eq!(mode(&node, &bound), None);
    // A fresh capture on the current publication of A is usable again.
    let pin = node.read(Select::Head).unwrap();
    let ledger = pin.ledger().ledger().clone();
    let fresh = CandidateObservation::from_versioned_replay(
        &pin,
        None,
        &HeaderEnvelope::new(BlockVersion::Prepared, header.clone()),
        &ledger,
        mining,
        (0, 0),
        None,
    );
    assert_eq!(mode(&node, &fresh), Some(MiningMode::Rowless));
}
