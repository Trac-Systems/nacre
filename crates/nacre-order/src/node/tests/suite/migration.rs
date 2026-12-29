mod migration {
    use super::super::*;
    use crate::node::policy1::{
        columns, migration,
        proof::RetainedProofs,
        row::{ItemWriter, RowLayout},
        stats,
        transition::{DecodePath, DecodedBody, MigrationPreflight},
    };
    use crate::{BlockVersion, ComparisonShape, HeaderEnvelope};
    use nacre_codec::{ListProof, VarU64, merkle_root};
    use nacre_exam::{Catalog, Draw, Policy1, View};
    use nacre_model::{FeedForward, Profile};
    use nacre_rules::{
        capacity::{POSITION_COST, WireLimits, forward_reserve},
        outcome::{Plan, Registry},
    };
    use nacre_store::{BudgetLimits, ChargePlan};

    fn active_base(base: &Catalog<Fixture>) -> Catalog<Fixture> {
        let pins = base.pins();
        let mut families = Registry::launch().families().to_vec();
        families[0].enabled = true;
        families[3].enabled = true;
        let registry = Registry::new(families).unwrap();
        let mut pool = tiny_genesis::objects()
            .get("Pool", &pins.pool)
            .unwrap()
            .wire()
            .to_vec();
        pool[..5].copy_from_slice(&[3, 0, 0, 1, 0]);
        pool.extend(registry.encode_extension().unwrap());
        let suites = tiny_genesis::objects().get("Suites", &pins.suites).unwrap().wire();
        base.rebind_policy1(
            nacre_exam::CatalogPins {
                pool: h(HashContext::ExamPool, &pool),
                ..pins
            },
            &pool,
            suites,
            Policy1::new(Arc::new(registry), Arc::default()),
        )
        .unwrap()
    }

    fn rows(
        layout: RowLayout<'_>,
        draw: &Draw<Fixture>,
        models: [Hash; 2],
        guard_outputs: &[(u64, Vec<u32>)],
        change: i64,
        variance: bool,
        veto: bool,
    ) -> (Vec<u8>, Vec<Hash>) {
        let mut wire =
            ItemWriter::new(Vec::new(), ComparisonShape::migration(), Some(layout)).unwrap();
        for (position, selected) in draw.items().iter().enumerate() {
            let kind = selected.row.kind;
            let forced = [if veto { items::F } else { 0 }];
            let checks: [&[u64]; 2] = match kind {
                9 => [&[0], &[0]],
                15 => [&forced, &[0]],
                16 => [&[0, 0], &[0, 0]],
                _ => [&[], &[]],
            };
            let (before, after, history) = if kind < 7 {
                let extra = 1000 * i64::from(position == 0 && variance);
                let per_row = change - i64::from(variance);
                (256_000, ((2000 - per_row - extra) * 128) as u64, &[][..])
            } else if kind >= 17 {
                let (value, history) = &guard_outputs[position - 1512];
                (*value, *value, history.as_slice())
            } else {
                (0, 0, &[][..])
            };
            wire.push([(before, checks[0]), (after, checks[1])], [history; 2])
                .unwrap();
        }
        let wire = wire.finish().unwrap();
        let ids = direct_ids(layout, &wire, draw.hash(), models);
        (wire, ids)
    }

    fn direct_ids(
        layout: RowLayout<'_>,
        wire: &[u8],
        draw: Hash,
        [before, after]: [Hash; 2],
    ) -> Vec<Hash> {
        let mut reader = Reader::new(wire);
        let count = VarU64::decode(&mut reader).unwrap().0;
        (0..count)
            .map(|position| {
                let row = layout.read_row(&mut reader, 0, position).unwrap();
                h(
                    HashContext::ExamResult,
                    &[&[3, 0][..], &draw, &before, &after, row.raw].concat(),
                )
            })
            .collect()
    }

    #[test]
    fn active_migration_uses_the_base_and_retains_each_measured_outcome() {
        let _work = crate::work::test_work();
        let dir = Temp::new();
        let table = ParameterTable::private_tiny();
        let bundle = tiny_genesis::genesis(&table);
        assert_eq!(table.value(5, "OutcomeEnabled"), Some(0));
        let node = Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source, vec![]).unwrap();
        let parent = &node.published.tip;
        let base = active_base(parent.exams.active());
        let proposal = [42; 32];
        let parent_id = parent.release.block_id;
        let draw = migration::draw(&base, net(), proposal, parent_id).unwrap();
        let [network, fork] = [
            net().network_id().to_le_bytes(),
            net().fork_id().to_le_bytes(),
        ];
        let seed = h(
            HashContext::MigrationDraw,
            &[&[1, 0][..], &network, &fork, &proposal, &parent_id].concat(),
        );
        assert_eq!(draw.seed(), seed);
        assert_eq!(draw.pool(), base.pins().pool);
        assert_ne!(
            draw.pool(),
            View::new(base.pins().pool, &[]).unwrap().hash()
        );
        let registry = base.policy1().unwrap().registry();
        let regular = base.draw_with_plan(seed, &Plan::initial(registry)).unwrap();
        assert_ne!(draw.hash(), regular.hash());
        assert_eq!(draw.encode_to_vec().len(), 112_819);
        let schedule = draw.schedule().unwrap();
        assert_eq!(draw.plan(), Some(&Plan::initial(registry)));
        assert!(schedule.bands().is_empty());
        assert_eq!(schedule.rows(), 1544);
        assert!(draw.generated_job(1543).is_err());
        assert!(draw.generated_job(1544).is_err());

        let ordinals: Vec<_> = draw.items().iter().map(|item| item.ordinal).collect();
        let layout = RowLayout::new(BlockVersion::Active, Some(schedule), &ordinals).unwrap();
        let load_jobs = || {
            (0..draw.items().len())
                .map(|position| {
                    scoring::Job::load_from(
                        &draw,
                        position,
                        &mut Source,
                        |kind, ordinal, source| {
                            assert!(kind < 25);
                            base.load_problem(kind, ordinal, source)
                        },
                    )
                    .unwrap()
                })
                .collect::<Vec<_>>()
        };
        let before = bundle.zero_model.clone();
        let mut config = before.config().clone();
        let FeedForward::Dense { width } = &mut config.layers[0].feed_forward else {
            panic!("tiny first layer");
        };
        *width += 16;
        let after = Manifest::zero(config).unwrap();
        let models = [&before, &after].map(Manifest::model_hash);
        assert_ne!(models[0], models[1]);
        let jobs = load_jobs();
        let endpoint = scoring::Endpoint::load(&node.env.store, &before).unwrap();
        let guard_outputs: Vec<_> = jobs[1512..]
            .iter()
            .zip(&draw.items()[1512..])
            .map(|(job, selection)| {
                let (score, history) = job
                    .run_with_history(&endpoint, selection.row.kind, None)
                    .unwrap();
                (score.value, history)
            })
            .collect();
        let budget = BudgetLimits {
            positions: 32_768,
            bytes: 17_179_869_184,
        };
        let charge = ChargePlan::preflight_migration(&before, &after, budget)
            .unwrap()
            .charge();
        let cost = [&before, &after].map(|model| items::cost(model, &jobs).unwrap());
        let preflight = MigrationPreflight {
            charge,
            one_unit: 300_000_000_000_000,
            forward_room: 720_000_000_000_000,
        };
        let work = preflight.check_pair(cost.iter().sum()).unwrap();
        assert_eq!(
            work,
            cost.iter().sum::<u128>() + charge.positions().unwrap() * POSITION_COST
        );
        let ordinary = ordinary(&node, parent_id, 1, &[]).unwrap();
        let mut header = BlockHeader::decode_exact(&ordinary.header).unwrap();
        header.item_count = 1544;
        let active_table = ParameterTable::active();
        let terms =
            SettlementParameters::from_checked_table(&active_table.encode_to_vec()).unwrap();
        let path = DecodePath {
            active: node.cursors[&parent_id].active().clone(),
            rules: Arc::new(Rules::project(&table, Some(terms)).unwrap()),
            migration: true,
        };
        let limits = WireLimits {
            body: 1 << 20,
            payload: 0,
            block: 2 << 20,
        };
        let column_layout =
            columns::RowLayout::migration(draw.hash(), &columns::stored_selection(&draw)).unwrap();
        for (delta, se, veto, passes) in [
            (0, 0, false, true),
            (-1, 0, false, false),
            (7, 1, false, false),
            (8, 1, false, true),
            (9, 1, false, true),
            (8, 1, true, false),
        ] {
            let (wire, ids) = rows(layout, &draw, models, &guard_outputs, delta, se != 0, veto);
            header.item_root = merkle_root(&ids);
            let transition = [11; 32];
            let body = [&[7, 0, 0, 0, 1][..], &transition, &[0], &wire].concat();
            header.body_id = h(HashContext::BlockBody, &body);
            header.part_root = merkle_root(&[&body]);
            header.package_bytes = body.len() as u64;
            let envelope = HeaderEnvelope::new(BlockVersion::Active, header.clone());
            let DecodedBody::Contextual(context) = path
                .decode_body(
                    &body,
                    &envelope,
                    &BTreeMap::new(),
                    body::BodyBounds {
                        live: limits,
                        landing: None,
                        max_edits: 0,
                        migration: true,
                    },
                )
                .unwrap()
            else {
                panic!("active migration body");
            };
            let (prefix, raw) = migration::split_body(context);
            assert_eq!(prefix.transition, Some(transition));
            assert!(prefix.improvement.is_none() && prefix.registrations.is_empty());
            assert_eq!(raw, wire);
            let (commitments, measured) = stats::scan(
                raw,
                stats::Comparisons {
                    layout: &column_layout,
                    schedule: Some(schedule),
                    first: 0,
                    models: &models,
                },
                header.item_count,
                &header.item_root,
                &parent.rules.order,
                |_, _| {},
            )
            .unwrap();
            assert_eq!(commitments.root, header.item_root);
            assert_eq!(
                (measured[0].quality, measured[0].se, measured[0].guards_pass),
                (delta, se, !veto)
            );
            let panel = Panel::active_migration(
                &draw,
                load_jobs(),
                [before.clone(), after.clone()],
                &wire,
                &header,
                work,
                None,
            )
            .unwrap();
            assert_eq!(panel.migration_passes(&parent.rules.order).unwrap(), passes);
            assert_eq!((panel.items.len(), panel.root()), (1544, header.item_root));
            assert_eq!(panel.endpoint_work, cost);
            assert_eq!(panel.work, work);
            let retained = RetainedProofs::new(
                &envelope,
                ComparisonShape::migration(),
                layout,
                draw.hash(),
                &models,
                &wire,
            )
            .unwrap();
            for index in [0, 1543] {
                let proof = panel.proof(envelope.id(), index).unwrap();
                assert_eq!(proof, retained.build(index as u64).unwrap());
                assert_eq!(panel.authenticate(&header, &proof).unwrap(), index);
                let mut reader = Reader::new(&proof[34..]);
                let row = layout.read_row(&mut reader, 0, index as u64).unwrap();
                assert_eq!(row.position, index as u64);
                assert_eq!(
                    ListProof::decode_exact(reader.remaining_bytes())
                        .unwrap()
                        .index(),
                    index as u64
                );
            }
        }
        let (valid, ids) = rows(layout, &draw, models, &guard_outputs, 0, false, false);
        header.item_root = merkle_root(&ids);
        for count in [1543, 1545, u64::MAX] {
            let mut raw = VarU64(count).encode_to_vec();
            raw.extend_from_slice(&valid[2..]);
            assert!(matches!(
                migration::read(&raw, &draw, models, &header),
                Err(Failure::Encoding(Error::InvalidValue(
                    "comparison row count"
                )))
            ));
        }
        for (offset, stage) in [
            (2, "item comparison"),
            (10, "item position"),
            (18, "item draw row"),
            (19, "item draw row"),
        ] {
            let mut raw = valid.clone();
            raw[offset] ^= 1;
            assert!(matches!(
                migration::read(&raw, &draw, models, &header),
                Err(Failure::Encoding(Error::InvalidValue(reason))) if reason == stage
            ));
        }
        assert!(migration::read(&valid[..valid.len() - 1], &draw, models, &header).is_err());
        assert!(migration::read(&[&valid[..], &[0]].concat(), &draw, models, &header).is_err());
        assert!(migration::read(&valid, &regular, models, &header).is_err());
        assert!(migration::read(&valid, &draw, [models[1], models[0]], &header).is_err());
        assert!(migration::read(&valid, &draw, models, &header).is_ok());
    }

    #[test]
    fn launch_and_widened_migration_position_and_work_vectors() {
        let old = Manifest::genesis(Profile::Nacre).unwrap();
        let mut wide = old.config().clone();
        let FeedForward::Moe { width, .. } = &mut wide.mtp.feed_forward else {
            panic!("launch MTP");
        };
        *width = 11_264;
        let limits = BudgetLimits {
            positions: 32_768,
            bytes: 17_179_869_184,
        };
        let one_unit = 300_000_000_000_000;
        let live = 720_000_000_000_000;
        let prior_panel = old.config().worst_panel_work().unwrap();
        let service = old.config().service_work().unwrap();
        for (config, positions, total, reserves) in [
            (
                old.config().clone(),
                4095,
                267_271_338_457_088,
                [546_486_723_436_448; 2],
            ),
            (
                wide,
                16_983,
                290_040_050_087_936,
                [569_255_435_067_296, 596_046_416_076_704],
            ),
        ] {
            // Distinct digest metadata for every field. No multi-GiB payload is allocated.
            let mut i = 0u64;
            let candidate = Manifest::build(config, |_, geometry, position| {
                i += 1;
                if positions == 4095 && i > 4095 {
                    return nacre_store::zero_hash(geometry.chunk_elements(position)?);
                }
                let mut digest = [1; 32];
                digest[..8].copy_from_slice(&i.to_le_bytes());
                Ok(digest)
            })
            .unwrap();
            let charge = ChargePlan::preflight_migration(&old, &candidate, limits)
                .unwrap()
                .charge();
            assert_eq!(charge.positions().unwrap(), positions);
            if positions == 16_983 {
                assert_eq!(charge.bytes, 6_579_297_280);
                assert_eq!(candidate.stats().parameters, 1_094_910_848);
            }
            let next_panel = candidate.config().worst_panel_work().unwrap();
            let next_service = candidate.config().service_work().unwrap();
            let forward = [
                forward_reserve(prior_panel, service, service).unwrap(),
                forward_reserve(next_panel, service, next_service).unwrap(),
            ];
            let columns = prior_panel + next_panel;
            let preflight = MigrationPreflight {
                charge,
                one_unit,
                forward_room: live - forward[0].max(forward[1]),
            };
            assert_eq!(preflight.check_pair(columns).unwrap(), total);
            assert_eq!(forward.map(|work| work + total), reserves);
            for keep in forward {
                let exact = MigrationPreflight {
                    charge,
                    one_unit,
                    forward_room: total,
                };
                assert_eq!(
                    exact.check_pair(columns - 1).unwrap() + keep,
                    total + keep - 1
                );
                assert_eq!(exact.check_pair(columns).unwrap() + keep, total + keep);
                assert!(matches!(
                    exact.check_pair(columns + 1),
                    Err(Failure::Invalid("forward capacity"))
                ));
            }
            let maximum = one_unit - positions * POSITION_COST;
            assert_eq!(preflight.check_pair(maximum - 1).unwrap(), one_unit - 1);
            assert_eq!(preflight.check_pair(maximum).unwrap(), one_unit);
            assert!(matches!(
                preflight.check_pair(maximum + 1),
                Err(Failure::Invalid("one-unit migration work"))
            ));
        }
    }
}
