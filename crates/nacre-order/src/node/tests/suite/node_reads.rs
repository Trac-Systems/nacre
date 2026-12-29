use super::*;
use crate::node::coordinator::publication_tests::{FixturePath, Training, mine, stage_empty};
use nacre_codec::{VarU64, exam::QUOTAS, merkle_root};

#[test]
fn scheduled_split_cancels_the_old_trial_without_a_draw() {
    let _work = crate::work::test_work();
    let (main_dir, split_dir) = (FixturePath::new(), FixturePath::new());
    let mut main = main_dir.open();
    let genesis = main.tip().release.block_id;
    let activation = 6;
    let mut parent = genesis;
    for _ in 1..activation {
        parent = stage_empty(&mut main, parent, [1; 32]);
    }
    main.follow([]).unwrap();
    let prior = main.read(Select::Head).unwrap();
    let proposal = [1; 32];
    let mut raw = 1u16.encode_to_vec();
    prior.at().network.encode(&mut raw);
    prior.at().fork.encode(&mut raw);
    activation.encode(&mut raw);
    proposal.encode(&mut raw);
    0u32.encode(&mut raw);
    let mut split = split_dir.open_with_rejections(vec![Rejection {
        activation,
        parent,
        proposal,
        artifact: None,
        digest: h(HashContext::ForkId, &raw),
    }]);
    for height in 1..activation {
        let input = main.read(Select::Height(height)).unwrap().inputs().unwrap();
        split.stage(input).unwrap();
    }
    split.follow([]).unwrap();
    let before = split.read(Select::Head).unwrap();
    assert_eq!(
        before.exam_plan(1, None).unwrap().state,
        ExamTrialState::Live
    );
    assert!(matches!(
        before.exam_plan(activation, None),
        Err(Failure::NotFound)
    ));
    let closed = before.exam_view(5).unwrap().hash();
    let snapshot = before.snapshot();
    let id = stage_empty(&mut split, parent, [1; 32]);
    split.follow([]).unwrap();
    let pin = split.read(Select::Head).unwrap();
    assert_eq!(pin.at().block_id, id);
    let cancelled = pin.exam_plan(1, None).unwrap();
    assert_eq!(cancelled.state, ExamTrialState::Cancelled { at: pin.at() });
    assert_eq!(cancelled.deadline.anchor, genesis);
    assert!(cancelled.draw.is_none());
    assert!(cancelled.budget.is_none());
    assert_eq!(pin.exam_view(5).unwrap().hash(), closed);
    assert!(matches!(pin.exam_view(6), Err(Failure::NotFound)));
    assert!(matches!(
        pin.exam_plan(activation, None),
        Err(Failure::NotFound)
    ));
    assert_eq!(
        pin.exam_plan(activation + 1, None).unwrap().deadline.anchor,
        id
    );
    let before = split.read_on(snapshot, Select::Head).unwrap();
    assert_eq!(
        before.exam_plan(1, None).unwrap().state,
        ExamTrialState::Live
    );
    let mut tip = id;
    for _ in activation + 1..=11 {
        tip = stage_empty(&mut split, tip, [1; 32]);
    }
    split.follow([]).unwrap();
    let after = split.read(Select::Head).unwrap();
    assert!(matches!(after.exam_view(7), Err(Failure::NotFound)));
    assert!(after.exam_plan(1, None).unwrap().draw.is_none());
    assert_eq!(
        after.exam_view(11).unwrap().base(),
        after.exam_plan(activation + 1, None).unwrap().pool,
    );
}

#[test]
fn checked_release_and_proof_survive_append_and_missing_retained_copy() {
    let _work = crate::work::test_work();
    let dir = FixturePath::new();
    let mut node = dir.open();
    let tokenizer = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("tokenizer fixture");
    node.env.tokenizer = Some(Arc::new(
        Tokenizer::load(std::path::Path::new(&tokenizer)).unwrap(),
    ));
    let genesis = node.read(Select::Head).unwrap();
    let plan = genesis.exam_plan(1, None).unwrap();
    assert_eq!(plan.state, ExamTrialState::Prospective);
    assert_eq!(plan.version, BlockVersion::Prepared);
    assert_eq!(plan.rules, genesis.genesis().rules);
    assert_eq!(plan.pool, genesis.entry.state.exams.active().pins().pool);
    assert_eq!(plan.deadline.anchor, genesis.at().block_id);
    assert_eq!(plan.rows, 1544);
    assert!(!plan.enabled);
    assert!(plan.plan.is_none());
    assert!(plan.draw.is_none());
    assert!(plan.families.is_empty());
    assert!(matches!(genesis.exam_plan(0, None), Err(Failure::NotFound)));
    assert!(matches!(genesis.exam_plan(2, None), Err(Failure::NotFound)));

    let training = Training::new(&node);
    let producer = [1; 32];
    let opening = training.enrollment(&node, producer);
    let mut tip = node.stage(opening).unwrap();
    let calendar = plan.deadline.heights;
    for _ in 2..calendar.b {
        tip = stage_empty(&mut node, tip, producer);
    }
    node.follow([]).unwrap();
    let parent = node.read(Select::Head).unwrap();
    assert_eq!(parent.at().block_id, tip);
    let snapshot = parent.snapshot();
    let terms = parent.exam_terms(1).unwrap();
    let input = parent.exam_draw_input(&terms).unwrap();
    let (delay, seed) = DelayProof::generate(&input, &terms.anchor.order).unwrap();
    let expected_draw = parent
        .training_view(plan.deadline)
        .unwrap()
        .draw(seed.hash())
        .unwrap()
        .hash();
    let early = node.read(Select::Height(calendar.f - 2)).unwrap();
    assert_eq!(early.exam_plan(1, Some(&delay)).unwrap().draw, None);
    let released = node.read(Select::Height(calendar.f - 1)).unwrap();
    assert_eq!(released.exam_plan(1, None).unwrap().draw, None);
    assert_eq!(
        released.exam_plan(1, Some(&delay)).unwrap().draw,
        Some(expected_draw)
    );
    let mut wrong = delay.ends().to_vec();
    wrong[0][0] ^= 1;
    let wrong = DelayProof::new(wrong, &terms.anchor.order).unwrap();
    assert!(released.exam_plan(1, Some(&wrong)).is_err());
    let proof = crate::TrialProof {
        anchor: plan.deadline.anchor,
        start: 1,
        trial: calendar.j,
        draw_height: calendar.s,
        draw_block: input.block_id,
        seed: seed.hash(),
        delay,
    };
    let (reveal, payloads) = training.reveal(expected_draw);
    let time = parent.order.median_at(0).unwrap() + 600_000 * calendar.b;
    let (candidate, bound, key) = node
        .prepare_scored_block(snapshot, producer, time, &proof, &[&reveal], &payloads)
        .unwrap()
        .expect("checked policy-0 landing");
    assert_eq!(snapshot, bound);
    let candidate = mine(candidate, key);
    let id = node.stage(candidate).unwrap();
    assert!(matches!(
        node.read_published_block(id),
        Err(Failure::WrongBranch)
    ));
    node.follow([]).unwrap();
    let prior = node.read_on(snapshot, Select::Head).unwrap();
    assert_eq!(prior.at().height, calendar.b - 1);
    assert_eq!(prior.exam_plan(1, None).unwrap().draw, None);

    let pin = node.read(Select::Head).unwrap();
    let landed = pin.exam_plan(1, None).unwrap();
    assert_eq!(landed.state, ExamTrialState::Landed);
    assert_eq!(landed.draw, Some(expected_draw));
    assert_eq!(landed.budget.unwrap().parent, prior.at());
    let view = pin.exam_view(calendar.s).unwrap();
    assert_eq!(view.base(), plan.pool);
    assert!(view.posts().is_empty());
    assert_eq!(
        pin.exam_view_origin(view.hash()).unwrap(),
        (pin.ancestor(calendar.s).unwrap(), 35),
    );
    let comparison = pin.exam_comparison(1).unwrap();
    assert_eq!(comparison.statistics.binding.draw, expected_draw);
    assert_eq!(comparison.leaves, 0..1544);
    assert_eq!(comparison.gain, Some(pin.header().unwrap().gain));
    assert_eq!(comparison.demand, Some(pin.header().unwrap().last_target));
    assert!(comparison.author_award.is_some());
    assert_eq!(comparison.coverage, ScoreCheckCoverage::Full { rows: 1544 });

    let old_output = pin.exam_item_proof(1, 1543).unwrap();
    let mut work = u128::MAX;
    let legacy = pin
        .item_proof(1543)
        .unwrap()
        .encode(&mut work, u128::MAX)
        .unwrap();
    assert_eq!(old_output, legacy);
    let page = pin.exam_item_proofs(1, 1541, 3).unwrap();
    assert_eq!(page.last(), Some(&old_output));
    assert!(matches!(
        pin.exam_item_proofs(1, 1541, 4),
        Err(Failure::NotFound)
    ));
    assert!(matches!(
        pin.exam_item_proof(1, 1544),
        Err(Failure::NotFound)
    ));
    assert!(matches!(pin.exam_item_proof(0, 0), Err(Failure::NotFound)));

    let pinned_model = node.model_at(&pin).unwrap();
    let record = pin.inputs.record(&id).unwrap();
    let mut work = u128::MAX;
    pin.comparison(0, &mut work).unwrap();
    let path = pin
        .archive
        .directory()
        .join(format!("{:020}.nbe", record.number));
    let saved = path.with_extension("r39-test-hold");
    std::fs::rename(&path, &saved).unwrap();
    let mut work = 0;
    assert!(matches!(
        pin.comparison(0, &mut work),
        Err(Failure::StagingCapacity("comparison proof work"))
    ));
    assert!(matches!(
        pin.exam_item_proof(1, 1543),
        Err(Failure::MissingData)
    ));
    assert!(matches!(pin.exam_plan(1, None), Err(Failure::MissingData)));
    assert!(matches!(
        pin.exam_view(calendar.s),
        Err(Failure::MissingData)
    ));
    std::fs::rename(&saved, &path).unwrap();
    assert_eq!(pin.exam_item_proof(1, 1543).unwrap(), old_output);

    let selected = pin.snapshot();
    struct UnknownMemory;
    impl capacity::Source for UnknownMemory {
        fn disk(&self, _: &std::path::Path) -> Option<u128> {
            Some(u128::MAX)
        }

        fn memory(&self) -> Option<u128> {
            None
        }
    }
    let source = std::mem::replace(&mut node.env.capacity_source, Arc::new(UnknownMemory));
    let limited = node.read_on(selected, Select::Head).unwrap();
    assert!(matches!(
        limited.exam_item_proof(1, 1543),
        Err(Failure::CapacityPending(_))
    ));
    node.env.capacity_source = source;
    assert_eq!(
        node.read_on(selected, Select::Head)
            .unwrap()
            .exam_item_proof(1, 1543)
            .unwrap(),
        old_output
    );
    let fork = stage_empty(&mut node, tip, [2; 32]);
    stage_empty(&mut node, fork, [2; 32]);
    node.follow([]).unwrap();
    assert!(matches!(
        node.read_on(selected, Select::Head),
        Err(Failure::WrongBranch)
    ));
    assert!(matches!(
        node.exam_diagnostics(id, 1),
        Err(Failure::WrongBranch)
    ));
    assert_eq!(
        node.read(Select::Head)
            .unwrap()
            .exam_plan(1, None)
            .unwrap()
            .draw,
        None
    );
    assert_eq!(
        pinned_model.manifest().model_hash(),
        comparison.statistics.binding.after
    );
}

#[test]
fn wide_row_membership_keeps_positions_and_histories_above_u16() {
    let _work = crate::work::test_work();
    let registry = Registry::new(
        Registry::launch()
            .families()
            .iter()
            .map(|family| Family {
                enabled: true,
                ..*family
            })
            .collect(),
    )
    .unwrap();
    let plan = Plan::new(&registry, 128, vec![0; registry.families().len()]).unwrap();
    let schedule = plan.schedule(&registry).unwrap();
    let shape = ComparisonShape::regular(BlockVersion::Active, Some(&schedule), 1).unwrap();
    assert_eq!(shape.item_count(), 73_224);
    let mut raw = VarU64(shape.item_count()).encode_to_vec();
    let stored = (0u8..)
        .zip(QUOTAS)
        .flat_map(|(kind, quota)| (0..quota).map(move |ordinal| (kind, ordinal)));
    let ordinals = stored
        .clone()
        .map(|(_, ordinal)| ordinal)
        .collect::<Vec<_>>();
    let generated = schedule
        .bands()
        .iter()
        .flat_map(|band| (0..band.quota()).map(|ordinal| (25, ordinal)));
    let models = [[41; 32], [42; 32]];
    let draw = [43; 32];
    let mut ids = Vec::new();
    for (position, (kind, ordinal)) in (0u64..).zip(stored.chain(generated)) {
        let start = raw.len();
        1u64.encode(&mut raw);
        position.encode(&mut raw);
        kind.encode(&mut raw);
        ordinal.encode(&mut raw);
        for _ in 0..2 {
            0u64.encode(&mut raw);
            let checks = match kind {
                9 | 15 => 1,
                16 => 2,
                _ => 0,
            };
            VarU64(checks).encode(&mut raw);
            for _ in 0..checks {
                0u64.encode(&mut raw);
            }
        }
        if kind >= 17 {
            for token in [1u32, 2] {
                VarU64(1).encode(&mut raw);
                token.encode(&mut raw);
            }
        }
        let preimage = [&[3, 0][..], &draw, &models[0], &models[1], &raw[start..]].concat();
        ids.push(h(HashContext::ExamResult, &preimage));
    }
    let fixture = FixturePath::new();
    let node = fixture.open();
    let candidate =
        fixture_payment::payment(&node, node.tip().release.block_id, [1; 32], &[]).unwrap();
    let header = BlockHeader {
        item_count: shape.item_count(),
        item_root: merkle_root(&ids),
        ..BlockHeader::decode_exact(&candidate.header).unwrap()
    };
    for (first, count) in [(65535, 3), (65535, 31), (schedule.rows() - 3, 3)] {
        let range = first..first + count;
        let layout = RowLayout::new(BlockVersion::Active, Some(&schedule), &ordinals).unwrap();
        let rows = ItemRows::new(&raw, header.item_count, shape, Some(layout)).unwrap();
        let rows = ExamRows {
            rows,
            shape,
            models: &models,
            draw,
            version: BlockVersion::Active,
            package: crate::node::policy1::page::RetainedPackage::exact(header.package_bytes),
            safety_jobs: &[],
            tokenizer: None,
        };
        let mut requested = Vec::new();
        let paths = rows
            .authenticate(&header, range.clone(), |row| {
                if range.contains(&row.position) {
                    requested.push(row);
                }
            })
            .unwrap();
        assert_eq!(paths.len(), count as usize);
        assert_eq!(requested.len(), paths.len());
        for (row, path) in requested.into_iter().zip(paths) {
            let index = shape.index(1, row.position).unwrap();
            assert_eq!(row.kind, 25);
            assert_eq!(row.histories[0].raw, &[1, 1, 0, 0, 0]);
            assert_eq!(row.histories[1].raw, &[1, 2, 0, 0, 0]);
            assert_eq!(path, ListProof::build(&ids, index).unwrap());
        }
    }
    assert!(ProofRange::new(65535..65567, header.item_count).is_err());
    assert!(shape.index(1, schedule.rows()).is_err());
    assert!(shape.index(1, u64::MAX).is_err());
}
