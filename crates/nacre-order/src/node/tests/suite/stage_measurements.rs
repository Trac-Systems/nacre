mod stage_measurements {
    use super::super::*;
    use crate::node::policy1::{
        causal::CausalReplay,
        columns,
        panel_memory::{PanelMemory, ScoreReservation, reservations},
        stats, usage,
    };
    use crate::{BlockVersion, HeaderEnvelope};
    use nacre_rules::{
        capacity::WireLimits,
        outcome::{Family, OutcomeDraw, Plan, Registry},
    };

    fn bounded(bytes: u128) -> capacity::MemoryAllowance {
        capacity::MemoryAllowance::new(Some(bytes))
    }

    #[test]
    fn active_stage_and_branch_switch_use_the_mined_private_journal() {
        use super::{active_freeze, transition_selection};
        use crate::node::policy1::journal;

        let _work = crate::work::test_work();
        let dir = Temp::new();
        let (mut node, active) = transition_selection::activated(&dir);
        active_freeze::with_tokenizer(&mut node);
        let registered = active_freeze::register(&node, active);
        let enrollment = active_freeze::enrollment(&node, active, &registered);
        let enrolled = node.stage(enrollment).unwrap();
        let trial = node.cursors[&enrolled].trial_at(6).unwrap();
        let parent = advance(&mut node, enrolled, trial.heights.b - 1, 1);
        node.switch(parent, None).unwrap();
        let pinned = node.tip();
        let ((input, producer_peak), producer) = reservations::measure(|| {
            input_allocations::measure_heap(|| active_freeze::checked_template(&node, parent, &registered))
        });
        let input = input.unwrap();
        let envelope = HeaderEnvelope::decode_framed(&input.header).unwrap();
        let header = envelope.fields();
        assert_eq!(envelope.version(), BlockVersion::Active);
        assert_eq!(header.bond, 0);
        assert!(header.item_count >= crate::shape::STORED_ROWS);
        assert_ne!(header.model, pinned.release.point.model);
        println!("active producer and template heap={}", producer_peak.peak);
        use ScoreReservation::*;
        for (phase, minimum_count) in [
            (ProducerRows, 1),
            (ProducerJob, 1),
            (ProducerBackend, 2),
            (TemplateRows, 1),
            (TemplateScan, 1),
            (CheckedRows, 1),
            (CheckedBackend, 1),
            (StoredHistoryJob, 1),
        ] {
            let charge = producer.charge(phase);
            assert!(
                charge.count >= minimum_count && charge.max_bytes > 0,
                "missing {phase:?} reservation"
            );
            println!(
                "{phase:?} reservations={} peak={}",
                charge.count, charge.max_bytes
            );
        }

        let (plan, _) = node
            .plan_stage_capacity(
                &pinned,
                &node.cursors[&parent],
                header,
                &input,
                true,
                bounded(u128::MAX),
            )
            .unwrap();
        let stage_peak = plan.additional_memory();
        let slot = node.archive.last_record().unwrap();
        node.env.capacity_source = Arc::new(CapacityFixture {
            memory: Some(stage_peak - 1),
            disk: Some(u128::MAX),
        });
        assert!(matches!(
            node.stage(input.clone()),
            Err(Failure::CapacityPending(_))
        ));
        assert_eq!(node.archive.last_record().unwrap(), slot);
        node.env.capacity_source = Arc::new(CapacityFixture {
            memory: Some(stage_peak),
            disk: Some(u128::MAX),
        });
        let ((staged, actual), stage_charges) =
            reservations::measure(|| input_allocations::measure_heap(|| node.stage(input)));
        assert_eq!(staged.unwrap(), envelope.id());
        assert_eq!(stage_charges.charge(CheckedBackend).count, 1);
        assert!(actual.peak > 0 && actual.peak <= stage_peak);
        println!("active stage heap={} plan={stage_peak}", actual.peak);
        let journal_record = || {
            let id = envelope.id();
            let name: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
            let path = dir.0.join("chain").join(format!("{name}.sample"));
            let raw = std::fs::read(path).expect("private record under mined active ID");
            assert_eq!(raw[0], journal::RECORD_VERSION);
            assert_eq!(&raw[1..33], &id);
            assert_eq!(raw.len() as u64, journal::ALL_BYTES);
            raw
        };
        let recorded = journal_record();
        let sibling = node
            .stage(ordinary(&node, parent, 2, &[]).unwrap())
            .unwrap();
        node.switch(sibling, None).unwrap();
        assert_eq!(node.tip().release.block_id, sibling);

        let old = node.selected_order().unwrap();
        let next = node
            .history_containing(envelope.id(), header.height)
            .unwrap();
        let mut attached = capacity::Plan::default();
        node.plan_pin_refresh(&mut attached).unwrap();
        node.plan_history_verification(&mut attached, next, header.height);
        node.plan_retained_replay(
            &mut attached,
            [(next, header.height), (old, header.height)],
            header.height - 1,
            true,
            None,
            bounded(u128::MAX),
        )
        .unwrap();
        let switch_peak = attached.additional_memory();
        node.env.capacity_source = Arc::new(CapacityFixture {
            memory: Some(switch_peak),
            disk: Some(u128::MAX),
        });
        let ((switched, actual), switch_charges) = reservations::measure(|| {
            input_allocations::measure_heap(|| node.switch(envelope.id(), None))
        });
        let switched = switched.unwrap();
        assert_eq!(switched.detach, [sibling]);
        assert_eq!(switched.attach, [envelope.id()]);
        assert_eq!(node.tip().release.block_id, envelope.id());
        assert_eq!(node.tip().release.point.model, header.model);
        assert_eq!(
            node.tip().ledger.improvements(),
            pinned.ledger.improvements() + 1
        );
        assert_eq!(journal_record(), recorded);
        assert_eq!(switch_charges.charge(CheckedBackend).count, 1);
        assert!(matches!(
            node.read(Select::Head).unwrap().score_check_coverage().unwrap(),
            ScoreCheckCoverage::Full { rows } if rows == header.item_count
        ));
        assert!(actual.peak > 0 && actual.peak <= switch_peak);
        println!(
            "active branch switch heap={} plan={switch_peak}",
            actual.peak
        );
    }

    #[test]
    fn scored_stage_and_pinned_checks_fit_measured_headroom() {
        let _work = crate::work::test_work();
        let dir = Temp::new();
        let table = ParameterTable::private_tiny();
        let (mut node, input, payout) = tiny_genesis::backed_candidate_from(dir.current_node(), &table);
        node.follow([]).unwrap();
        let pinned = node.tip();
        let envelope = crate::HeaderEnvelope::decode_framed(&input.header).unwrap();
        let header = envelope.fields();
        let parent = &node.nodes[&header.parent].state;
        let order = &node.cursors[&header.parent];
        assert!(order.height() >= 144);
        let (plan, _) = node
            .plan_stage_capacity(parent, order, header, &input, true, bounded(u128::MAX))
            .unwrap();
        let peak = plan.additional_memory();
        let slot = node.archive.last_record().unwrap();
        const READER_BYTES: u128 = 4 << 20;
        let reader = {
            let mut request = usage::Request::staged(usage::Row::History);
            request
                .hold(usage::Use::Readers, READER_BYTES, 0..=2)
                .unwrap();
            node.reserve(request, bounded(u128::MAX)).unwrap()
        };
        let debit = {
            reader.enter(0).unwrap();
            reader.debit(usage::Use::Readers, READER_BYTES).unwrap()
        };
        // The unpinned plan fits the host with room to spare. The same
        // input must wait while a separately admitted reader holds memory.
        node.env.capacity_source = Arc::new(CapacityFixture {
            memory: Some(peak + reader.limit() - 1),
            disk: Some(u128::MAX),
        });
        let short = node.stage(input.clone());
        assert!(
            matches!(short, Err(Failure::CapacityPending(_))),
            "{short:?}"
        );
        assert_eq!(node.archive.last_record().unwrap(), slot);
        assert!(!node.staged(envelope.id()));
        assert!(Arc::ptr_eq(&pinned, &node.tip()));
        drop((debit, reader));
        assert_eq!(node.usage.reserved(), 0);

        node.env.capacity_source = Arc::new(CapacityFixture {
            memory: Some(peak),
            disk: Some(u128::MAX),
        });
        let (staged, actual) = input_allocations::measure_heap(|| node.stage(input));
        assert_eq!(staged.unwrap(), envelope.id());
        assert!(actual.peak > 0 && actual.peak <= peak);
        println!("stage heap={} plan={peak}", actual.peak);

        let panel = node.nodes[&envelope.id()].panel.as_ref().unwrap();
        assert_ne!(panel.models[0].model_hash(), panel.models[1].model_hash());
        let pair = items::dispute_models_memory(&panel.models).unwrap();
        let (endpoints, actual) =
            input_allocations::measure_heap(|| panel.endpoints(0, &node.env.store, false).unwrap());
        assert!(actual.peak > 0 && actual.peak <= pair);
        let backend = plan
            .checkpoint()
            .report(node.env.capacity_source.as_ref())
            .unwrap()
            .categories[&capacity::Category::CacheAndScales]
            .additional_memory;
        assert!(actual.peak <= backend);
        drop(endpoints);

        let params = &pinned.rules.order;
        for (mode, label) in [(Check::Sample, "private"), (Check::All, "full")] {
            let checks = panel.check_plan(header, params, mode, 0).unwrap();
            let memory = plan.scoring_allowance(bounded(peak)).unwrap();
            let (proof, measured) = input_allocations::measure_heap(|| {
                panel.private_check(header, &node.env, params, &checks, 0, memory)
            });
            assert!(proof.unwrap().is_none());
            assert!(measured.peak >= actual.live as u128);
            assert!(measured.peak <= memory.remaining().unwrap());
            println!(
                "{label} heap={} allowance={}",
                measured.peak,
                memory.remaining().unwrap()
            );
        }
        let mut completed = 0;
        let memory = plan.scoring_allowance(bounded(peak)).unwrap();
        let (cancelled, measured) = input_allocations::measure_heap(|| {
            panel.private_check_with_progress(
                header,
                &node.env,
                params,
                &items::CheckPlan::All,
                0,
                memory,
                |finished| {
                    if finished {
                        completed += 1;
                    } else if completed == 1 {
                        return Err(Failure::Pending);
                    }
                    Ok(())
                },
            )
        });
        assert!(matches!(cancelled, Err(Failure::Pending)));
        assert_eq!(completed, 1);
        assert!(measured.peak > 0 && measured.peak <= memory.remaining().unwrap());
        println!("cancelled replay heap={}", measured.peak);
        assert!(Arc::ptr_eq(&pinned, &node.tip()));
        node.env.capacity_source = fixed_capacity(u128::MAX);
        let sibling = payment(&node, header.parent, payout, &[]).unwrap();
        let sibling = node.stage(sibling).unwrap();
        node.switch(sibling, None).unwrap();
        let old = node.selected_order().unwrap();
        let next = node
            .history_containing(envelope.id(), header.height)
            .unwrap();
        let mut attached = capacity::Plan::default();
        node.plan_pin_refresh(&mut attached).unwrap();
        node.plan_history_verification(&mut attached, next, header.height);
        node.plan_retained_replay(
            &mut attached,
            [(next, header.height), (old, header.height)],
            header.height - 1,
            true,
            None,
            bounded(u128::MAX),
        )
        .unwrap();
        let peak = attached.additional_memory();
        node.env.capacity_source = Arc::new(CapacityFixture {
            memory: Some(peak),
            disk: Some(u128::MAX),
        });
        let (switched, measured) =
            input_allocations::measure_heap(|| node.switch(envelope.id(), None));
        let switched = switched.unwrap();
        assert_eq!(switched.detach, [sibling]);
        assert_eq!(switched.attach, [envelope.id()]);
        assert_eq!(node.tip().release.block_id, envelope.id());
        assert!(measured.peak > 0 && measured.peak <= peak);
        println!("attached replay heap={} plan={peak}", measured.peak);
    }

    #[test]
    fn wide_column_scan_measures_a_mined_two_comparison_range() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../reference/traces-node/landings/funded");
        let load = |name| std::fs::read(fixture.join(name)).unwrap();
        let rules = Rules::new(&ParameterTable::private_tiny()).unwrap();
        let envelope = HeaderEnvelope::decode_framed(&load("landing.header")).unwrap();
        let header = envelope.fields();
        let raw = load("landing.body");
        header.verify_body_id(&raw).unwrap();
        let limits = WireLimits {
            body: 4 << 20,
            payload: 1 << 30,
            block: 2 << 30,
        };
        let (prefix, items, _) = body::BodyPrefix::read(
            &raw,
            header,
            &rules,
            &BTreeMap::new(),
            &body::BodyBounds {
                live: limits,
                landing: Some(limits),
                max_edits: 2,
                migration: false,
            },
            BlockVersion::Active,
        )
        .unwrap();
        let improvement = prefix.improvement.unwrap();
        let expected: serde_json::Value = serde_json::from_slice(&load("expected.json")).unwrap();
        let models = [
            parse_hash(expected["ancestor_model"].as_str().unwrap()).unwrap(),
            improvement.edits[0].after,
            improvement.edits[1].after,
        ];
        let registry = Registry::new(
            Registry::launch()
                .families()
                .iter()
                .map(|&family| Family {
                    enabled: family.id == 0,
                    ..family
                })
                .collect(),
        )
        .unwrap();
        let draw = OutcomeDraw::decode_exact(&load("draw.nbe"), &registry).unwrap();
        let schedule = draw.plan.schedule(&registry).unwrap();
        let ordinal_wire = load("ordinals.nbe");
        let counts = PanelMemory::new(raw.len() as u128, header.item_count, Some(&schedule));
        assert!(counts.scan < 1 << 20);
        let contents = items.remaining_bytes();
        let (columns, measured) = input_allocations::measure_heap(|| {
            let mut ordinals = Reader::new(&ordinal_wire);
            let stored: Vec<_> = draw
                .base
                .rows
                .as_slice()
                .iter()
                .map(|row| columns::StoredEntry {
                    kind: row.kind,
                    ordinal: u32::decode(&mut ordinals).unwrap(),
                })
                .collect();
            let layout = columns::RowLayout::regular(draw.hash(), &stored, &schedule).unwrap();
            stats::scan(
                contents,
                stats::Comparisons {
                    layout: &layout,
                    schedule: Some(&schedule),
                    first: 1,
                    models: &models,
                },
                header.item_count,
                &header.item_root,
                &rules.order,
                |_, _| {},
            )
            .unwrap()
            .0
        });
        assert_eq!(columns.root, header.item_root);
        assert_eq!(
            columns.comparisons[0].after_scores,
            columns.comparisons[1].before_scores
        );
        assert!(
            measured.peak > 0 && measured.peak <= counts.scan,
            "scan used {} bytes of {} planned",
            measured.peak,
            counts.scan
        );
        assert!(measured.peak < contents.len() as u128);
        assert!(contents.len() as u128 <= counts.retained);
        let manifest = Manifest::genesis(nacre_model::Profile::NacreTiny).unwrap();
        let mut demand = capacity::ReplayDemand::default();
        demand.add(
            raw.len() as u128,
            raw.len() as u128,
            Some((header, envelope.version())),
        );
        let mut plan = capacity::Plan::default();
        reservations::measure(|| {
            demand.active_panel(raw.len() as u128, header.item_count, Some(&schedule));
            demand
                .prepare(&mut plan, &manifest, &rules.order, false, 0)
                .unwrap();
        });
        let actual = plan
            .category(capacity::Category::ItemChecks)
            .additional_memory
            - capacity::draw_jobs_memory(0)
            - demand.endpoints * manifest.stats().encoded_bytes * 4;
        // The live row copy and the scan overlap at admission. Use the
        // verified wire span and allocator result as independent lower bounds.
        assert!(
            actual.saturating_sub(counts.retained) >= measured.peak,
            "replay scan reservation"
        );
        assert!(
            actual.saturating_sub(counts.scan) >= contents.len() as u128,
            "replay retained row reservation"
        );
        let backend = plan
            .category(capacity::Category::CacheAndScales)
            .additional_memory;
        let pair = items::dispute_models_memory(&[manifest.clone(), manifest]).unwrap();
        assert!(
            backend >= pair + counts.retained + counts.job,
            "replay checked rows, job and backend reservations: {backend} < {pair} + {} + {}",
            counts.retained,
            counts.job
        );
        println!(
            "wide scan heap={} scan={} wire={}",
            measured.peak,
            counts.scan,
            contents.len()
        );
    }

    #[test]
    fn generated_job_workspace_precedes_causal_execution() {
        let dir = Temp::new();
        let table = ParameterTable::private_tiny();
        let node = tiny_genesis::node(&dir, &table);
        let manifest = node
            .env
            .store
            .read_manifest(node.tip().release.point.model)
            .unwrap();
        let registry = Registry::new(
            Registry::launch()
                .families()
                .iter()
                .map(|&family| Family {
                    enabled: family.id == 3,
                    ..family
                })
                .collect(),
        )
        .unwrap();
        let mut levels = vec![0; registry.families().len()];
        levels[3] = 7;
        let schedule = Plan::new(&registry, 2, levels)
            .unwrap()
            .schedule(&registry)
            .unwrap();
        let band = *schedule.bands().last().unwrap();
        assert_eq!(band.factor(), 126);
        let endpoint = scoring::Endpoint::load(&node.env.store, &manifest).unwrap();
        let tokenizer = nacre_text::Tokenizer::load(Path::new(
            &std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap(),
        ))
        .unwrap();
        let workspace = PanelMemory::new(1 << 20, schedule.rows(), Some(&schedule)).job;
        let run = |memory| {
            CausalReplay::new(&schedule, [0; 32], Some(&tokenizer), bounded(memory)).generate(
                band.first(),
                0,
                &endpoint,
            )
        };
        let (short, _) = reservations::measure(|| run(workspace - 1));
        assert!(
            matches!(short, Err(Failure::CapacityPending(_))),
            "missing CausalJob reservation"
        );
        let (outcome, measured) = input_allocations::measure_heap(|| run(workspace));
        let outcome = outcome.unwrap();
        assert!(!outcome.ids.is_empty());
        assert!(measured.peak > 0 && measured.peak <= workspace);
        let retry = run(workspace + 1).unwrap();
        assert_eq!((outcome.value, outcome.ids), (retry.value, retry.ids));
        println!("retrieval heap={} job allowance={workspace}", measured.peak);
    }
}
