mod budgets {
    use super::super::*;
    use crate::node::policy1::{
        bill::{Auxiliary, BlockBill, Evaluation, PanelWork},
        price::{PriceTerms, ScheduledPrice},
    };
    use nacre_codec::List;
    use nacre_ledger::{BountyRecord, BountySequence, BountyTag, BountyTerms, BountyTest};
    use nacre_model::Profile;
    use nacre_rules::{
        capacity::{POSITION_COST, ScoreEnvelope},
        outcome::{Family, Plan, Registry},
    };
    use nacre_scorer::cost::{WorkCost, WorkItem, packed_bytes};

    fn envelope(live: u128, landing: u128) -> ScoreEnvelope {
        ScoreEnvelope {
            live,
            landing,
            slots: 2,
            standalone: 0,
        }
    }

    #[test]
    fn adjacent_prefixes_bill_each_production_endpoint_once() {
        let registry = Registry::new(
            Registry::launch()
                .families()
                .iter()
                .map(|&family| Family {
                    enabled: true,
                    ..family
                })
                .collect(),
        )
        .unwrap();
        let schedule = Plan::new(&registry, 1, vec![0; registry.families().len()])
            .unwrap()
            .schedule(&registry)
            .unwrap();
        let layout = Manifest::genesis(Profile::Nacre).unwrap();
        let price = ScheduledPrice::new(
            PriceTerms::from_table(&ParameterTable::active()).unwrap(),
            &layout,
            &schedule,
            Exponents::default(),
        )
        .unwrap();
        // One stored input provides a compact actual-price oracle. The
        // generated production increment still covers the full launch draw.
        let item = WorkItem::Loss { length: 160 };
        let cost = WorkCost::new(layout.config()).unwrap();
        let load = 9_011_284_500_480;
        let generated = 1_151_009_595_785_216;
        assert_eq!(cost.cold(layout.stats().encoded_bytes).unwrap(), load);
        let endpoint = price.actual([item]).unwrap();
        assert_eq!(endpoint, load + cost.item(item).unwrap() + generated);

        assert_eq!(PanelWork::new(&[], 0).unwrap().total(), 0);
        assert!(PanelWork::new(&[], 1).is_err());
        assert!(PanelWork::new(&[endpoint], 0).is_err());
        for (prices, positions) in [(&[endpoint; 3][..2], 4095), (&[endpoint; 3][..], 8666)] {
            let prefix = PanelWork::new(prices, positions).unwrap();
            assert_eq!(prefix.endpoints, prices.len() as u128 * endpoint);
            assert_eq!(prefix.total(), prefix.endpoints + positions * POSITION_COST);
            for landing in [prefix.total() - 1, prefix.total(), prefix.total() + 1] {
                let bill = BlockBill::new(
                    envelope(prefix.total() + 1, landing),
                    prefix,
                    PanelWork::default(),
                );
                assert_eq!(bill.is_ok(), landing >= prefix.total());
            }
        }
    }

    #[test]
    fn auxiliary_work_uses_live_room_and_keeps_prior_charges() {
        let regular = PanelWork::new(&[7, 11], 1).unwrap();
        let initial = regular.total();
        let expected = 19 + 23 + 31;
        for live in [
            initial + expected - 1,
            initial + expected,
            initial + expected + 1,
        ] {
            let mut bill =
                BlockBill::new(envelope(live, initial), regular, PanelWork::default()).unwrap();
            bill.charge(
                Auxiliary::ScoreDispute,
                Evaluation {
                    work: 19,
                    check: 29,
                },
            )
            .unwrap();
            bill.charge(
                Auxiliary::Bounty,
                Evaluation {
                    work: 23,
                    check: 37,
                },
            )
            .unwrap();
            // The action journal may revert the bounty transaction even
            // after both endpoints have already been evaluated.
            let before = bill.statement();
            let provider = bill.charge(
                Auxiliary::ProviderDispute,
                Evaluation {
                    work: 31,
                    check: 41,
                },
            );
            if live < initial + expected {
                assert!(matches!(
                    provider,
                    Err(Failure::Invalid("provider dispute block score budget"))
                ));
                assert_eq!(bill.statement(), before);
            } else {
                provider.unwrap();
                let statement = bill.statement();
                assert_eq!(statement.auxiliary_work, expected);
                assert_eq!(statement.auxiliary_check_work, 29 + 37 + 41);
                assert_eq!(statement.regular_work, 18);
                assert_eq!(statement.position_work, POSITION_COST);
                assert_eq!(statement.total, initial + expected);
                assert_eq!(bill.remaining(), live - statement.total);
            }
        }
    }

    #[test]
    fn attempted_migration_keeps_both_passes_and_positions_on_loss() {
        let migration = PanelWork::new(&[131_437_182_843_904; 2], 4095).unwrap();
        let attempt = 267_271_338_457_088;
        assert_eq!(migration.total(), attempt);
        for successor in [attempt - 1, attempt, attempt + 1] {
            let predecessor = attempt + 1;
            // A successful switch uses both ceilings. The non-selected
            // successor applies no ceiling to the measured loss.
            let won = BlockBill::new(
                envelope(predecessor.min(successor), predecessor),
                PanelWork::default(),
                migration,
            );
            assert_eq!(won.is_ok(), successor >= attempt);
            let failed = BlockBill::new(
                envelope(predecessor, predecessor),
                PanelWork::default(),
                migration,
            )
            .unwrap()
            .statement();
            assert_eq!(failed.regular_work, 0);
            assert_eq!(failed.auxiliary_work, migration.endpoints);
            assert_eq!(failed.positions, 4095);
            assert_eq!(failed.total, attempt);
        }
        assert!(BlockBill::new(envelope(u128::MAX, u128::MAX), migration, migration).is_err());
    }

    #[test]
    fn arithmetic_limits_are_checked_before_publishing_a_statement() {
        assert!(PanelWork::new(&[u128::MAX, 1], 0).is_err());
        assert_eq!(
            PanelWork::new(&[u128::MAX - 1, 1], 0).unwrap().total(),
            u128::MAX
        );
        let positions = u128::MAX / POSITION_COST;
        let residual = u128::MAX % POSITION_COST;
        assert!(PanelWork::new(&[0, 0], positions + 1).is_err());
        assert_eq!(
            PanelWork::new(&[residual - 1, 1], positions)
                .unwrap()
                .total(),
            u128::MAX
        );
        assert!(PanelWork::new(&[residual, 1], positions).is_err());
        let mut bill = BlockBill::new(
            envelope(u128::MAX, u128::MAX),
            PanelWork::default(),
            PanelWork::default(),
        )
        .unwrap();
        bill.charge(
            Auxiliary::Bounty,
            Evaluation {
                work: 1,
                check: u128::MAX,
            },
        )
        .unwrap();
        let before = bill.statement();
        assert!(
            bill.charge(Auxiliary::ScoreDispute, Evaluation { work: 1, check: 1 })
                .is_err()
        );
        assert_eq!(bill.statement(), before);
    }

    #[test]
    fn service_prices_include_genesis_and_expire_after_sixteen_heights() {
        let mut prices = vec![500];
        assert_eq!(service::price(0, &prices).unwrap(), 500);
        for height in 1..16 {
            prices = service::append(1, &prices);
            assert_eq!(service::price(height, &prices).unwrap(), 500);
        }
        assert!(matches!(
            service::price(15, &prices[..15]),
            Err(Failure::Pending)
        ));
        prices = service::append(2, &prices);
        assert_eq!(service::price(16, &prices).unwrap(), 2);
        assert!(matches!(
            service::price(17, &prices[..15]),
            Err(Failure::Pending)
        ));
        prices = service::append(3, &prices);
        assert_eq!(service::price(17, &prices).unwrap(), 3);
    }

    #[test]
    fn bounty_rejects_live_budget_and_missing_memory_before_endpoint_entry() {
        use replay::callback_tests::ReadFailure;

        let _work = crate::work::test_work();
        let dir = Temp::new();
        let mut node = dir.current_node();
        let genesis = node.tip().release.block_id;
        let id = advance(&mut node, genesis, 1, 1);
        let order = node.prefix(id).unwrap();
        let model = node.tip().release.point.model;
        let manifest = bounty::load(&node.env, model).unwrap();
        let tag = BountyTag {
            height: 1,
            position: 0,
            commit: [1; 32],
            author: [2; 32],
            before: model,
            after: model,
            rules: order.active().rules,
        };
        let test = BountyTest(
            List::new(vec![BountySequence {
                ids: List::new(vec![0; 129]).unwrap(),
                first: 1,
            }])
            .unwrap(),
        );
        let items = [WorkItem::Loss { length: 129 }];
        let cost = 4 * bounty::price(&manifest, &items).unwrap();
        let check_load = order.active().parameters.value(6, "CheckLoad");
        let layout = manifest.config();
        let local = 4 * WorkCost::new(layout)
            .unwrap()
            .check_cost(items, packed_bytes(layout).unwrap(), check_load)
            .unwrap();
        let bounty = BountyRecord {
            depositor: tag.author,
            rate: 1,
            deposit: BountyRecord::deposit(1).unwrap(),
            creator: tag.author,
            terms: BountyTerms {
                amount: 1,
                test_commitment: test.hash(),
                test_cost_units: cost,
                min_gain: 1,
                open_until: 1,
                reveal_by: 2,
            },
            tags: List::new(vec![tag, BountyTag { position: 1, ..tag }]).unwrap(),
            revealed: false,
            gains: List::new(vec![]).unwrap(),
        };
        let mut checks = bounty::Checks {
            env: &node.env,
            order: &order,
            budget: 0,
            work: 0,
            local: 0,
            local_failure: None,
        };
        let memory = capacity::MemoryAllowance::new(Some(u128::MAX));
        let open = |limit| {
            BlockBill::new(
                envelope(limit, 0),
                PanelWork::default(),
                PanelWork::default(),
            )
            .unwrap()
        };
        let mut short = open(cost - 1);
        ReadFailure::Missing.check_not_reached("bounty endpoint", || {
            assert_eq!(
                checks.evaluate_in_block(&bounty, &test, &mut short, memory),
                Err(Error::InvalidValue("bounty work or score"))
            );
        });
        assert_eq!(short.statement().total, 0);

        let mut contract_limited = bounty.clone();
        contract_limited.terms.test_cost_units -= 1;
        let mut unused = open(cost);
        ReadFailure::Missing.check_not_reached("bounty endpoint", || {
            assert_eq!(
                checks.evaluate_in_block(&contract_limited, &test, &mut unused, memory),
                Ok(None)
            );
        });
        assert_eq!(unused.statement().total, 0);

        let mut exact = open(cost);
        ReadFailure::Missing.check_not_reached("bounty endpoint", || {
            let missing = capacity::MemoryAllowance::new(None);
            assert_eq!(
                checks.evaluate_in_block(&bounty, &test, &mut exact, missing),
                Err(Error::InvalidValue("missing-data"))
            );
        });
        assert!(matches!(
            checks.local_failure.take(),
            Some(Failure::CapacityPending(_))
        ));
        assert_eq!(exact.statement().total, 0);

        let (resident, scratch) = scoring::endpoint_memory(&manifest, true).unwrap();
        let peak = resident + scratch;
        let pinned = capacity::MemoryAllowance::new(Some(peak))
            .reserve(1)
            .unwrap();
        ReadFailure::Missing.check_not_reached("bounty endpoint", || {
            assert_eq!(
                checks.evaluate_in_block(&bounty, &test, &mut exact, pinned),
                Err(Error::InvalidValue("missing-data"))
            );
        });
        assert!(matches!(
            checks.local_failure.take(),
            Some(Failure::CapacityPending(_))
        ));
        assert_eq!(exact.statement().total, 0);

        // The serial endpoint peak is admitted
        // beside everything already live: the copied job and work item, two
        // pairs and gains, and the four charged manifests.
        let live = size_of::<nacre_scorer::Sequence>()
            + size_of::<WorkItem>()
            + 129 * 4
            + 2 * (size_of::<[Manifest; 2]>() + size_of::<i64>());
        let required = live as u128 + 4 * capacity::manifest_memory(&manifest) + peak;
        let mut short = open(cost);
        ReadFailure::Missing.check_not_reached("bounty endpoint", || {
            let memory = capacity::MemoryAllowance::new(Some(required - 1));
            assert_eq!(
                checks.evaluate_in_block(&bounty, &test, &mut short, memory),
                Err(Error::InvalidValue("missing-data"))
            );
        });
        assert!(matches!(
            checks.local_failure.take(),
            Some(Failure::CapacityPending(_))
        ));
        assert_eq!(short.statement().total, 0);
        for extra in [0, 1] {
            let limit = cost + extra;
            let mut bill = open(limit);
            let mut bounty = bounty.clone();
            bounty.terms.test_cost_units = limit;
            let memory = capacity::MemoryAllowance::new(Some(required + extra));
            assert_eq!(
                checks.evaluate_in_block(&bounty, &test, &mut bill, memory),
                Ok(Some(vec![0, 0]))
            );
            assert_eq!(bill.statement().total, cost);
            assert_eq!(bill.statement().auxiliary_check_work, local);
        }
    }
}
