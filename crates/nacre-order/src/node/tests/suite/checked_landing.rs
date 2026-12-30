mod checked_landing {
    use super::super::*;
    use crate::{
        BlockVersion, CheckedBody, HeaderEnvelope, TrialProof,
        node::{
            policy1::{
                causal::CausalReplay,
                close::{Measurement, OutcomeClock},
                limits,
                row::{ItemRows, ItemWriter, RowLayout},
                stats,
            },
            replay::{TemplateFields, preview_template},
        },
    };
    use nacre_codec::merkle_root_iter;
    use nacre_exam::{Catalog, Policy1};
    use nacre_ledger::{
        AcceptedAward, AccountSigningContext, AuthorityContent, AuthorityPolicy, HeightJournal,
        ScoreTemplate, Signer, score_signing_message,
    };
    use nacre_rules::{
        GenesisDocuments, PoolCommitments,
        admission::{CommitmentCore, stamp_passes},
        capacity::POSITION_COST,
        grants::ScoreRows,
        outcome::{Difficulty, Family, Plan, Registry},
        trials::{RevealCore, TrainingVersion, hiding_preimage_for},
    };
    use nacre_text::Tokenizer;

    const ACTIVE: BlockVersion = BlockVersion::Active;
    const TRAINING: TrainingVersion = TrainingVersion::Active;
    const PRODUCER: Hash = [27; 32];
    const RECIPIENT: Hash = [28; 32];
    const TRANSFER: u128 = 200_000;
    fn memory() -> capacity::MemoryAllowance {
        capacity::MemoryAllowance::new(Some(u128::MAX))
    }

    type FixtureNode = Coordinator<tiny_genesis::CatalogFixture, Fixture>;

    pub(super) fn active_fixture(
        catalog: &Catalog<Fixture>,
        registry: &Registry,
    ) -> (
        Arc<Rules>,
        crate::ActiveRules,
        Catalog<Fixture>,
        Measurement,
    ) {
        use crate::parameters::profile::HistoricalDefinitions;

        let prior = ParameterTable::private_tiny();
        let table = ParameterTable::active()
            .with_values(&[
                (6, "InitialWork", 8),
                (6, "WorkMin", 1),
                (6, "Segments", 4),
                (6, "Steps", 32),
                (6, "StampBits", 8),
                (6, "FreeBits", 1),
            ])
            .unwrap();
        let mut definition = tiny_genesis::genesis(&prior).rules;
        let data = tiny_genesis::objects();
        let old_pool = data.get("Pool", &definition.pool).unwrap().wire();
        let suites = data.get("Suites", &definition.guards).unwrap().wire();
        let mut pool = [&[3, 0, 0, 1, 0], &old_pool[5..]].concat();
        pool.extend(registry.encode_extension().unwrap());
        let pins = PoolCommitments::from_policy1_raw(&pool, suites, registry).unwrap();
        definition.predecessor = definition.hash();
        definition.parameters = table.hash();
        definition.pool = pins.pool();

        let docs = GenesisDocuments::pinned().unwrap();
        let formats = docs.formats();
        let order = crate::OrderParameters::from_verified_rules(HistoricalDefinitions {
            installed: definition.hash(),
            rules: &definition,
            formats,
            prepared_pin: formats.hash(),
            table: &table,
            pool: pins,
        })
        .unwrap();
        let terms = SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap();
        let mut rules = Rules::project(&prior, Some(terms)).unwrap();
        rules.order = order.clone();
        rules.table = table;
        let active = crate::ActiveRules {
            fork: 0,
            rules: definition.hash(),
            parameters: order,
            pool: definition.pool,
            guards: definition.guards,
        };
        rules.documents = Some((definition, formats.clone()));
        let measurement =
            Measurement::new(&rules.table, rules.documents.as_ref(), registry).unwrap();
        let catalog = catalog
            .rebind_policy1(
                nacre_exam::CatalogPins {
                    pool: active.pool,
                    ..catalog.pins()
                },
                &pool,
                suites,
                Policy1::new(Arc::new(registry.clone()), Arc::default()),
            )
            .unwrap();
        (Arc::new(rules), active, catalog, measurement)
    }

    fn mine(mut header: BlockHeader, order: &BlockHistory) -> Vec<u8> {
        let key = order.next_work_key().unwrap();
        loop {
            match header.verify_work_for(ACTIVE, &key) {
                Ok(()) => return HeaderEnvelope::new(ACTIVE, header).encode_to_vec(),
                Err(Error::InvalidValue("block puzzle")) => header.nonce += 1,
                Err(error) => panic!("test work: {error}"),
            }
        }
    }

    #[allow(clippy::too_many_arguments, reason = "exact fixture fields")]
    fn wire(
        order: &BlockHistory,
        active: &crate::ActiveRules,
        journal: &HeightJournal<'_>,
        close: HeightClose<'_>,
        items: Option<(u64, Hash)>,
        body: &[u8],
        payload: &[u8],
        funding: Option<(Hash, ScoreRows, AuthorityPolicy)>,
    ) -> Vec<u8> {
        let package = [body, payload].concat();
        let template = preview_template(
            order,
            journal,
            close,
            TemplateFields {
                active,
                time_ms: order.median_at(order.height()).unwrap() + 1,
                parameters: active.parameters.hash(),
                items,
                improving: items.is_some(),
                parent_improvements: 0,
                body,
                package_bytes: package.len() as u64,
                part_root: merkle_root_iter(package.chunks(1 << 20)),
                bond: funding.map_or(0, |_| journal.score_bond(close.producer).unwrap()),
                grant: funding.map(|(grant, ..)| grant),
            },
        )
        .unwrap();
        let mut raw = template.encode_to_vec();
        funding.is_some().encode(&mut raw);
        if let Some((grant, rows, policy)) = funding {
            let message =
                score_signing_message(net(), &template.encode_to_vec(), &grant, policy, rows)
                    .unwrap();
            raw.extend(grant);
            raw.extend(tiny_genesis::mining_key().sign(&message).unwrap().to_nbe().unwrap());
        }
        raw.extend([0; 16]);
        let header = HeaderEnvelope::decode_bounded(&raw, &active.parameters)
            .unwrap()
            .fields()
            .clone();
        mine(header, order)
    }

    fn context(order: &BlockHistory, active: &crate::ActiveRules, kind: BlockKind) -> BlockContext {
        BlockContext {
            net: net(),
            genesis: order.genesis_id(),
            parent: order.tip_id(),
            pool: active.pool,
            kind,
        }
    }

    fn ordinary_journal<'a>(
        parent: &'a Snapshot<Fixture>,
        order: &BlockHistory,
    ) -> HeightJournal<'a> {
        let trial = attempt(net(), order.opening().unwrap().0);
        parent
            .ledger
            .begin_staggered_height_with_upgrades(
                &parent.rules.terms,
                context(order, order.active(), BlockKind::Ordinary(trial)),
                Some(trial),
                None,
                parent.upgrades.retiring(),
            )
            .unwrap()
    }

    fn run(
        node: &FixtureNode,
        order: &BlockHistory,
        parent: &Snapshot<Fixture>,
        input: &BlockInput,
    ) -> Result<replay::Candidate<Fixture>> {
        node.env.replay(
            &node.service_branch(order),
            parent,
            input,
            &mut tiny_genesis::CatalogFixture,
            &node.inputs,
            None,
            memory(),
        )
    }

    fn bootstrap(
        node: &FixtureNode,
        plan: Plan,
        registry: &Registry,
    ) -> (BlockHistory, Snapshot<Fixture>) {
        let mut parent = (*node.tip()).clone();
        let mut order = node.prefix(parent.release.block_id).unwrap();
        let (rules, active, catalog, measurement) = active_fixture(parent.exams.active(), registry);
        let journal = parent
            .ledger
            .begin_height(
                &rules.terms,
                context(&order, &active, BlockKind::Activation { migration: false }),
            )
            .unwrap();
        let mut book = parent.upgrades.clone();
        book.set_test_outcome(OutcomeClock::test_state(
            measurement,
            Difficulty::new(plan, 1),
            1,
        ));
        let close = HeightClose {
            accepted: &[],
            gain: 0,
            model: parent.release.point.model,
            minimum: parent.ledger.state().minimum,
            upgrade: book.commitment(active.rules).unwrap(),
            producer: PRODUCER,
        };
        // The bridge and genesis rules have their own integration tests.
        // Seed this checked test branch at the first switched height.
        let raw = wire(
            &order,
            &active,
            &journal,
            close,
            None,
            &[7, 0, 0, 0, 0, 0, 0],
            &[],
            None,
        );
        let header = HeaderEnvelope::decode_bounded(&raw, &active.parameters).unwrap();
        let template = ScoreTemplate::decode_exact(&raw[..crate::HEADER_PREFIX_BYTES]).unwrap();
        let settled = journal
            .close_with_rows(close, &template, None, header.fields().nonce, 1544)
            .unwrap()
            .settled;
        let staged = order.stage_envelope(header, Some(active), None).unwrap();
        let checked = order.check_body(&staged, CheckedBody::Transition).unwrap();
        let release = Release::new(
            order.network(),
            0,
            checked.id(),
            Point {
                height: 1,
                model: close.model,
            },
        )
        .unwrap();
        let mut ledger = settled.ledger().clone();
        let mut account = Account::with_balance(150_000_000);
        account.auth = Some(AuthRule::Single(Box::new(key().public_key().unwrap())));
        ledger
            .insert(
                LedgerKey::Account(SENDER),
                LedgerLeaf::Account(Box::new(account)),
            )
            .unwrap();
        let mut opening = settled.state().clone();
        opening.supply = ledger.outstanding().unwrap();
        opening.ledger = ledger.root();
        parent.ledger = SettledLedger::from_state(1, 0, opening, ledger).unwrap();
        parent.release = release;
        parent.services.insert(0, parent.services[0]);
        let service = service::Point::new(
            nacre_model::Profile::NacreTiny,
            crate::node::capacity::maxima::Source {
                height: parent.release.point.height,
                model: parent.release.point.model,
                value: parent.services[0],
            },
            parent.parent_delivery.price(),
            parent.budget.live_budget,
            &rules,
            &parent.ledger,
        )
        .unwrap();
        parent.service_history.insert(0, Arc::new(service));
        parent.rules = rules;
        parent.exams = ExamHistory::new(catalog);
        parent.upgrades = book;
        let _undo = parent
            .capacity
            .check_height(parent.parent_delivery, 1, Delivery::default())
            .unwrap();
        order.push_checked(checked).unwrap();
        (order, parent)
    }

    fn train_auth(core: &[u8], purpose: SigningPurpose) -> AuthorityContent {
        train_auth_for(core, purpose, TRAINING)
    }

    fn train_auth_for(
        core: &[u8],
        purpose: SigningPurpose,
        version: TrainingVersion,
    ) -> AuthorityContent {
        let signer = AccountSigningContext::from_training_core(
            net(),
            purpose,
            purpose.signer_role(),
            SENDER,
            core,
            version,
        )
        .unwrap();
        AuthorityContent {
            signer: Signer::Master,
            initial: None,
            proof: Proof::new(vec![key().sign(signer.message()).unwrap()]).unwrap(),
        }
    }

    fn transaction(terms: SettlementParameters, height: u64, nonce: u64, action: &[u8]) -> Vec<u8> {
        let mut core = vec![2, 0];
        net().network_id().encode(&mut core);
        net().fork_id().encode(&mut core);
        SENDER.encode(&mut core);
        0u16.encode(&mut core);
        nonce.encode(&mut core);
        core.extend([0, 0]);
        2u128.encode(&mut core);
        17u128.encode(&mut core);
        1_500_000u64.encode(&mut core);
        height.encode(&mut core);
        core.extend([0, 1]);
        core.extend(action);
        core.push(0);
        let purpose = SigningPurpose::Tx;
        let signer = AccountSigningContext::from_transaction_core(
            net(),
            purpose,
            purpose.signer_role(),
            SENDER,
            &core,
            terms.authority_policy(),
        )
        .unwrap();
        let mut signed = vec![2, 0];
        signed.extend(core);
        Proof::new(vec![key().sign(signer.message()).unwrap()])
            .unwrap()
            .encode(&mut signed);
        signed.push(0);
        signed
    }

    fn execute(
        journal: &mut HeightJournal<'_>,
        parent: &Snapshot<Fixture>,
        raw: &[u8],
        grant: bool,
    ) {
        let tx =
            SignedTx::read(&mut Reader::new(raw), parent.rules.terms.authority_policy()).unwrap();
        journal
            .include_transaction(&tx.request(net(), parent.ledger.state().base_rate))
            .unwrap();
        if grant {
            journal.execute_mining_grant().unwrap();
        } else {
            journal.execute_actions().unwrap();
        }
        assert_eq!(
            journal.receipts()[0].outcome,
            Outcome::Success,
            "grant setup: {grant}"
        );
    }

    fn ordinary_active(
        node: &FixtureNode,
        order: &mut BlockHistory,
        parent: &Snapshot<Fixture>,
        registration: Option<&[u8]>,
        setup_grant: bool,
    ) -> Snapshot<Fixture> {
        let mut body = vec![7, 0, registration.is_some().into()];
        if let Some(raw) = registration {
            body.extend_from_slice(raw);
        }
        let mut journal = ordinary_journal(parent, order);
        body.push(setup_grant.into());
        if setup_grant {
            let tx = transaction(
                parent.rules.terms,
                journal.height(),
                0,
                &tiny_genesis::mining_grant_action(2 * tiny_genesis::FIRST_SCORE_BOND),
            );
            execute(&mut journal, parent, &tx, true);
            body.extend(tx);
        }
        body.extend([0, 0, 0]);
        let close = HeightClose {
            accepted: &[],
            gain: 0,
            model: parent.release.point.model,
            minimum: parent.ledger.state().minimum,
            upgrade: parent.upgrades.commitment(order.active().rules).unwrap(),
            producer: PRODUCER,
        };
        let input = BlockInput {
            header: wire(
                order,
                order.active(),
                &journal,
                close,
                None,
                &body,
                &[],
                None,
            ),
            body,
            payloads: BTreeMap::new(),
        };
        let checked = run(node, order, parent, &input).unwrap();
        assert!(checked.panel.is_none());
        assert_eq!(checked.block.header().gain, 0);
        assert_eq!(checked.block.header().last_target, order.last_target());
        assert_eq!(checked.state.ledger.improvements(), 0);
        assert_eq!(
            checked.state.ledger.state().minimum,
            parent.ledger.state().minimum
        );
        assert_eq!(
            checked.state.release.point.model,
            parent.release.point.model
        );
        assert!(
            checked.state.windows[&checked.state.ledger.height()]
                .outcome()
                .is_some()
        );
        order.push_checked(checked.block).unwrap();
        checked.state
    }

    #[test]
    fn active_none_and_mixed_landing_are_atomic() {
        active_landing(false);
    }

    #[test]
    fn active_funded_outcome_landing_checks_wide_rows_and_locks() {
        active_landing(true);
    }

    /// One registered v7 commitment on an active trial: the branch at its
    /// landing parent and at its draw block, and the opening's inputs.
    struct Registered {
        node: FixtureNode,
        order: BlockHistory,
        parent: Snapshot<Fixture>,
        early: (BlockHistory, Snapshot<Fixture>),
        trial: Trial,
        start: nacre_rules::admission::RegistrationStart,
        manifest: Manifest,
        raw: Vec<u8>,
        payload: Hash,
        salt: Hash,
        commit: Hash,
        terms: SettlementParameters,
    }

    fn registered(dir: &Temp, funded: bool) -> Registered {
        let table = ParameterTable::private_tiny();
        let mut node = tiny_genesis::node(dir, &table);
        let tokenizer = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
        node.env.tokenizer = Some(Arc::new(Tokenizer::load(&tokenizer).unwrap()));
        assert_eq!(table.value(5, "OutcomeEnabled"), Some(0));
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
        let plan = Plan::new(
            &registry,
            u32::from(funded),
            vec![0; registry.families().len()],
        )
        .unwrap();
        let (mut order, mut parent) = bootstrap(&node, plan, &registry);

        let (trial, start) = order.opening().unwrap();
        let manifest = node
            .env
            .store
            .read_manifest(parent.release.point.model)
            .unwrap();
        let limits = Window::opening_limits(&parent.rules, start, &parent).unwrap();
        let payload = tiny_genesis::model_edit(&manifest, 0, 1.0, false);
        let declaration = payload
            .declaration(parent.release.point.height, &limits)
            .unwrap();
        let raw = payload.encode(&limits).unwrap();
        let payload = h(HashContext::EditPayload, &raw);
        let salt = [45; 32];
        let (fee, stamp_bits) = parent
            .rules
            .registrations
            .terms(start.context, declaration.uses.len() as u128, false)
            .unwrap();
        assert_eq!(fee, 0);
        let declaration = declaration.encode(&limits).unwrap();
        let mut commit = CommitmentCore {
            context: start.context,
            rules: order.active().rules,
            pool: order.active().pool,
            author: SENDER,
            payer: SENDER,
            hidden: h(
                HashContext::CommitHide,
                &hiding_preimage_for(start.context, SENDER, salt, payload, TRAINING),
            ),
            bounty: None,
            expected: None,
            declaration: &declaration,
            fee,
            stamp: 0,
        };
        let mut signed = loop {
            let core = commit.wire_for(TRAINING);
            if stamp_passes(&core, stamp_bits) {
                break core;
            }
            commit.stamp += 1;
        };
        let terms = parent.rules.terms;
        signed.extend(
            train_auth(&signed, SigningPurpose::CommitSign)
                .to_nbe(terms.authority_policy().caps)
                .unwrap(),
        );
        signed.push(0);
        let commit = h(HashContext::Commit, &signed);

        parent = ordinary_active(&node, &mut order, &parent, Some(&signed), funded);
        assert_eq!(
            parent
                .registered
                .iter()
                .map(|row| row.id)
                .collect::<Vec<_>>(),
            [commit]
        );
        while order.height() < trial.heights.s {
            parent = ordinary_active(&node, &mut order, &parent, None, false);
        }
        let early = (order.clone(), parent.clone());
        while order.height() < trial.heights.b - 1 {
            parent = ordinary_active(&node, &mut order, &parent, None, false);
        }
        Registered {
            node,
            order,
            parent,
            early,
            trial,
            start,
            manifest,
            raw,
            payload,
            salt,
            commit,
            terms,
        }
    }

    /// Refused at the leading u16 under the frozen version 7.
    #[track_caller]
    fn refused<T>(result: std::result::Result<T, Failure>, actual: u16) {
        match result {
            Err(Failure::Encoding(Error::UnsupportedVersion {
                expected: 7,
                actual: found,
            })) if found == actual => {}
            Err(error) => panic!("version {actual}: {error:?}"),
            Ok(_) => panic!("version {actual} accepted"),
        }
    }

    /// The producer decodes a signed opening under its
    /// trial's frozen training version, as the landing replay does.
    /// The leading u16 must agree with it. The live terms are not consulted.
    #[test]
    fn openings_decode_under_the_frozen_training_version() {
        let _work = crate::work::test_work();
        let dir = Temp::new();
        let Registered {
            node,
            order,
            parent,
            early,
            trial,
            start,
            raw,
            payload,
            salt,
            commit,
            terms,
            ..
        } = registered(&dir, false);
        let frozen = parent.windows[&trial.heights.a].outcome().unwrap();
        let view = parent.trial_exams[&trial.heights.a]
            .view(exam_trial(trial))
            .unwrap();
        let input = order.draw_input().unwrap();
        let (delay, seed) = crate::DelayProof::generate(&input, &parent.rules.order).unwrap();
        let draw = view.draw_with_plan(seed.hash(), frozen.plan()).unwrap();
        let opening = RevealCore {
            context: start.context,
            commit,
            author: SENDER,
            draw: draw.hash(),
            salt,
            payload,
            length: raw.len() as u64,
            signals: 0,
        };
        let signed = |version: TrainingVersion| {
            let reveal = opening.wire_for(version);
            let auth = train_auth_for(&reveal, SigningPurpose::RevealSign, version);
            [reveal, auth.to_nbe(terms.authority_policy().caps).unwrap()].concat()
        };
        let v7 = signed(TrainingVersion::Active);
        let v6 = signed(TrainingVersion::Prepared);
        let mut v8 = v7.clone();
        v8[0] = 8;
        let proof = TrialProof {
            anchor: trial.anchor,
            start: trial.heights.a,
            trial: trial.heights.j,
            draw_height: input.s,
            draw_block: input.block_id,
            seed: seed.hash(),
            delay,
        };
        let payloads = BTreeMap::from([(payload, raw.clone())]);
        let time_ms = order.median_at(order.height()).unwrap() + 1;

        // A v7 opening passes the check-ahead, the landing-parent check and
        // the producer.
        let mut ahead = node.fixture_landing_pin(&early.0, &early.1).unwrap();
        let mut landing = node.fixture_landing_pin(&order, &parent).unwrap();
        let predicted = ahead
            .check_trial(&proof, &v7, &payloads)
            .expect("v7 check-ahead");
        let compared = landing
            .check_trial(&proof, &v7, &payloads)
            .expect("v7 on the landing parent");
        assert!(!predicted.exact && compared.exact);
        assert_eq!(predicted.decision.models, compared.decision.models);
        assert!(
            landing
                .prepare(PRODUCER, time_ms, &proof, &[&v7], &payloads)
                .unwrap()
                .is_some()
        );
        // Any other leading u16 is refused before scoring.
        for (wire, actual) in [(&v6, 6), (&v8, 8)] {
            refused(ahead.check_trial(&proof, wire, &payloads), actual);
            refused(landing.check_trial(&proof, wire, &payloads), actual);
            refused(
                landing.prepare(PRODUCER, time_ms, &proof, &[wire], &payloads),
                actual,
            );
        }

        // The version comes from the trial's frozen terms, never from the live
        // terms of the pinned parent.
        // The same projection as the fixture's, from the policy-0 terms.
        let mut live = early.1.clone();
        let mut rules = Rules::project(&ParameterTable::private_tiny(), None).unwrap();
        rules.order = live.rules.order.clone();
        rules.table = live.rules.table.clone();
        assert_eq!(
            rules.terms.authority_policy().training_version,
            TrainingVersion::Prepared
        );
        live.rules = Arc::new(rules);
        let mut live = node.fixture_landing_pin(&early.0, &live).unwrap();
        refused(live.check_trial(&proof, &v6, &payloads), 6);
        let decision = live
            .check_trial(&proof, &v7, &payloads)
            .expect("v7 under the frozen version")
            .decision;
        assert_eq!(decision.models, predicted.decision.models);
    }

    /// A policy-1 `work/check-trial` counts its rows on
    /// both the check-ahead and the landing-parent path, and a named device
    /// backend is refused explicitly instead of silently scoring on the CPU.
    /// The CPU and `auto` still check, with the same decision.
    #[test]
    fn active_checks_count_rows_and_refuse_a_named_device() {
        let _work = crate::work::test_work();
        let dir = Temp::new();
        let Registered {
            node,
            order,
            parent,
            early,
            trial,
            start,
            raw,
            payload,
            salt,
            commit,
            terms,
            ..
        } = registered(&dir, false);
        let frozen = parent.windows[&trial.heights.a].outcome().unwrap();
        let view = parent.trial_exams[&trial.heights.a]
            .view(exam_trial(trial))
            .unwrap();
        let input = order.draw_input().unwrap();
        let (delay, seed) = crate::DelayProof::generate(&input, &parent.rules.order).unwrap();
        let draw = view.draw_with_plan(seed.hash(), frozen.plan()).unwrap();
        let opening = RevealCore {
            context: start.context,
            commit,
            author: SENDER,
            draw: draw.hash(),
            salt,
            payload,
            length: raw.len() as u64,
            signals: 0,
        };
        let reveal = opening.wire_for(TrainingVersion::Active);
        let auth = train_auth_for(&reveal, SigningPurpose::RevealSign, TrainingVersion::Active);
        let v7 = [reveal, auth.to_nbe(terms.authority_policy().caps).unwrap()].concat();
        let proof = TrialProof {
            anchor: trial.anchor,
            start: trial.heights.a,
            trial: trial.heights.j,
            draw_height: input.s,
            draw_block: input.block_id,
            seed: seed.hash(),
            delay,
        };
        let payloads = BTreeMap::from([(payload, raw.clone())]);
        let mut decisions = Vec::new();
        for (pinned, exact) in [(&early, false), (&(order.clone(), parent.clone()), true)] {
            for device in ["metal", "cuda"] {
                let mut pin = node.fixture_landing_pin(&pinned.0, &pinned.1).unwrap();
                pin.use_scoring_backend(device);
                let rows = RowProgress::default();
                match pin.check_trial_observed(&proof, &v7, &payloads, Some(&rows)) {
                    Err(Failure::Unsupported) => {}
                    other => panic!("{device} on an active check (exact {exact}): {:?}", other.map(|check| check.exact)),
                }
                assert_eq!(rows.read().scored, 0);
            }
            for backend in ["cpu", "auto"] {
                let mut pin = node.fixture_landing_pin(&pinned.0, &pinned.1).unwrap();
                pin.use_scoring_backend(backend);
                let rows = RowProgress::default();
                let checked = pin
                    .check_trial_observed(&proof, &v7, &payloads, Some(&rows))
                    .unwrap_or_else(|error| panic!("{backend} active check: {error:?}"));
                assert_eq!(checked.exact, exact);
                let count = rows.read();
                assert!(count.total > 0, "{backend}: no rows expected (exact {exact})");
                assert_eq!(count.scored, count.total, "{backend} (exact {exact})");
                assert!(count.started_ms.is_some());
                decisions.push(checked.decision.models);
            }
        }
        assert!(decisions.windows(2).all(|pair| pair[0] == pair[1]));
    }

    #[allow(
        clippy::too_many_lines,
        reason = "single landed history and late failures"
    )]
    fn active_landing(funded: bool) {
        let _work = crate::work::test_work();
        let dir = Temp::new();
        let Registered {
            node,
            order,
            parent,
            early,
            trial,
            start,
            manifest,
            raw,
            payload,
            salt,
            commit,
            terms,
        } = registered(&dir, funded);
        let mut early = node.fixture_landing_pin(&early.0, &early.1).unwrap();
        let idle = ordinary_active(&node, &mut order.clone(), &parent, None, false);
        assert!(!idle.windows.contains_key(&trial.heights.a));
        assert!(idle.receipts.is_empty());
        assert_eq!(
            idle.ledger.state().supply,
            parent.ledger.state().supply + nacre_rewards::BLOCK_PAY
        );

        let window = &parent.windows[&trial.heights.a];
        let frozen = window.outcome().unwrap();
        let history = &parent.trial_exams[&trial.heights.a];
        let view = history.view(exam_trial(trial)).unwrap();
        let input = order.draw_input().unwrap();
        let (delay, seed) = crate::DelayProof::generate(&input, &parent.rules.order).unwrap();
        let draw = view.draw_with_plan(seed.hash(), frozen.plan()).unwrap();
        let schedule = frozen.schedule();
        let draw_id = draw.hash();
        let opening = RevealCore {
            context: start.context,
            commit,
            author: SENDER,
            draw: draw_id,
            salt,
            payload,
            length: raw.len() as u64,
            signals: 0,
        };
        let reveal = opening.wire_for(TRAINING);
        let auth = train_auth(&reveal, SigningPurpose::RevealSign);
        let mut signed_reveal = reveal.clone();
        signed_reveal.extend(auth.to_nbe(terms.authority_policy().caps).unwrap());
        let proof = TrialProof {
            anchor: trial.anchor,
            start: trial.heights.a,
            trial: trial.heights.j,
            draw_height: input.s,
            draw_block: input.block_id,
            seed: seed.hash(),
            delay: delay.clone(),
        };
        let payloads = BTreeMap::from([(payload, raw.clone())]);
        let prediction = early.check_trial(&proof, &signed_reveal, &payloads);
        let mut landing = node.fixture_landing_pin(&order, &parent).unwrap();
        let comparison = landing.check_trial(&proof, &signed_reveal, &payloads);
        let prediction = prediction.expect("policy-1 preview on the draw block");
        let comparison = comparison.expect("policy-1 preview on the landing parent");
        assert!(!prediction.exact);
        assert!(comparison.exact);
        assert_eq!(prediction.landing, trial.heights.b);
        assert_eq!(comparison.landing, trial.heights.b);
        assert_eq!(prediction.decision.draw, draw_id);
        assert_eq!(comparison.decision.draw, draw_id);
        assert_eq!(prediction.decision.demand, order.demand().unwrap());
        assert_eq!(prediction.decision.models, comparison.decision.models);
        assert_eq!(prediction.decision.accepted_gain, comparison.decision.accepted_gain);
        let (effective, envelope) = window
            .landing_limits(
                &parent,
                &manifest,
                0,
                replay::score_envelope(&parent, Exponents::default(), Exponents::default(), 0)
                    .unwrap(),
            )
            .unwrap();
        let (models, _) = window
            .preview(
                &node.env,
                &parent,
                commit,
                &raw,
                (Exponents::default(), envelope),
            )
            .unwrap();
        let model_ids = [models[0].model_hash(), models[1].model_hash()];
        let ends = models
            .iter()
            .map(|m| scoring::Endpoint::load(&node.env.store, m).unwrap())
            .collect::<Vec<_>>();
        let jobs = items::load_jobs(&draw, view, &mut tiny_genesis::CatalogFixture).unwrap();
        let ordinals = draw
            .items()
            .iter()
            .map(|item| item.ordinal)
            .collect::<Vec<_>>();
        let layout = RowLayout::new(ACTIVE, Some(schedule), &ordinals).unwrap();
        let shape = crate::ComparisonShape::regular(ACTIVE, Some(schedule), 1).unwrap();
        let mut writer = ItemWriter::new(Vec::new(), shape, Some(layout)).unwrap();
        let tokenizer = node.env.tokenizer.as_deref();
        for (pos, job) in jobs.iter().enumerate() {
            let kind = draw.items()[pos].row.kind;
            let [(before, left), (after, right)] =
                [0, 1].map(|i| job.run_with_history(&ends[i], kind, tokenizer).unwrap());
            writer
                .push(
                    [
                        (before.value, before.checks.as_slice()),
                        (after.value, after.checks.as_slice()),
                    ],
                    [&left, &right],
                )
                .unwrap();
        }
        let causal = CausalReplay::new(schedule, seed.hash(), tokenizer, memory());
        for position in crate::shape::STORED_ROWS..schedule.rows() {
            let job = schedule.job(seed.hash(), position).unwrap();
            let [before, after] =
                [0, 1].map(|i| causal.generate(position, job.ordinal, &ends[i]).unwrap());
            writer
                .push(
                    [(before.value, &[]), (after.value, &[])],
                    [&before.ids, &after.ids],
                )
                .unwrap();
        }
        let items = writer.finish().unwrap();
        let mut result_ids = Vec::new();
        let rows = ItemRows::new(&items, shape.item_count(), shape, Some(layout)).unwrap();
        let mut measured = stats::Accumulator::new(Some(schedule), 1);
        let mut last_position = 0;
        let mut last_history = None;
        for row in rows {
            let row = row.unwrap();
            last_position = items.len() - row.raw.len();
            if row.kind == 25 {
                let mut ids = row.histories[1].tokens();
                let id = ids.next().unwrap();
                last_history = Some((items.len() - (ids.len() + 1) * 4, id));
            }
            let checks = row.scores.map(|score| score.checks().collect::<Vec<_>>());
            measured
                .push_row(
                    row.comparison,
                    row.position,
                    row.kind,
                    row.ordinal,
                    [
                        (row.scores[0].value, &checks[0]),
                        (row.scores[1].value, &checks[1]),
                    ],
                )
                .unwrap();
            result_ids.push(h(
                HashContext::ExamResult,
                &[&[3, 0][..], &draw_id, &model_ids[0], &model_ids[1], row.raw].concat(),
            ));
        }
        let measured = measured
            .finish(
                crate::outcome_settlement::ComparisonBinding {
                    draw: draw_id,
                    before: model_ids[0],
                    after: model_ids[1],
                },
                &parent.rules.order,
                |_| {},
            )
            .unwrap();
        let gain = u64::try_from(measured.quality).unwrap();
        assert!(measured.guards_pass && u128::from(gain) >= measured.threshold);
        assert!(gain >= order.demand().unwrap());
        for decision in [&prediction.decision, &comparison.decision] {
            assert_eq!(decision.gain, measured.quality);
            assert_eq!(decision.standard_error, measured.se);
            assert_eq!(decision.guards_pass, measured.guards_pass);
            assert_eq!(decision.accepted_gain, Some(gain));
            assert_eq!(
                decision.tally.wins + decision.tally.losses + decision.tally.ties,
                schedule.rows()
            );
        }

        let time_ms = order.median_at(order.height()).unwrap() + 1;
        let work = landing
            .prepare(PRODUCER, time_ms, &proof, &[&signed_reveal], &payloads)
            .unwrap()
            .expect("checked policy-1 work template");
        let mut template = work.test_input().clone();
        let header = HeaderEnvelope::decode_bounded(&template.header, &parent.rules.order).unwrap();
        assert_eq!(header.version(), ACTIVE);
        assert_eq!(header.fields().item_count, schedule.rows());
        assert_eq!(header.fields().item_root, merkle_root_iter(result_ids.iter().copied()));
        assert!(template.body.ends_with(&items));
        assert_eq!(template.payloads, payloads);
        template.header = mine(header.fields().clone(), &order);
        let landed = run(&node, &order, &parent, &template).unwrap();
        assert_eq!(landed.state.release.point.model, model_ids[1]);
        assert_eq!(landed.state.ledger.improvements(), 1);
        assert_eq!(landed.block.header().gain, gain);

        let mut journal = parent
            .ledger
            .begin_staggered_height_with_upgrades(
                &terms,
                context(
                    &order,
                    order.active(),
                    BlockKind::Improvement {
                        attempt: window.attempt,
                        start_root: window.snapshot.root(),
                    },
                ),
                Some(attempt(net(), order.opening().unwrap().0)),
                None,
                parent.upgrades.retiring(),
            )
            .unwrap();
        journal
            .verify_enrolled_opening(
                &window.signed_registration(commit).unwrap().1,
                &reveal,
                &auth,
            )
            .unwrap();
        let mut transfer = vec![0];
        RECIPIENT.encode(&mut transfer);
        [0u8; 32].encode(&mut transfer);
        TRANSFER.encode(&mut transfer);
        let tx = transaction(terms, journal.height(), u64::from(funded), &transfer);
        execute(&mut journal, &parent, &tx, false);

        let mut body = vec![7, 0, 0, 1];
        body.extend(tx);
        body.extend([0, 1]);
        trial.anchor.encode(&mut body);
        trial.heights.a.encode(&mut body);
        trial.heights.j.encode(&mut body);
        input.s.encode(&mut body);
        input.block_id.encode(&mut body);
        seed.hash().encode(&mut body);
        view.view().hash().encode(&mut body);
        draw_id.encode(&mut body);
        delay.encode(&mut body);
        merkle_root_iter([commit]).encode(&mut body);
        body.push(1);
        body.extend(&reveal);
        body.extend(auth.to_nbe(terms.authority_policy().caps).unwrap());
        measured.quality.encode(&mut body);
        let credit_offset = body.len();
        0u64.encode(&mut body);
        gain.encode(&mut body);
        model_ids[1].encode(&mut body);
        let row_offset = body.len();
        body.extend(items);
        let award = AcceptedAward {
            commit,
            author: SENDER,
            gain,
            bounty: None,
        };
        let mut book = parent.upgrades.clone();
        let closing = book
            .finish(journal.height(), [(0, gain)], journal.ledger())
            .unwrap();
        journal.defer_proposal_closing(closing);
        let producer = if funded { SENDER } else { PRODUCER };
        let close = HeightClose {
            accepted: &[award],
            gain,
            model: model_ids[1],
            minimum: parent.ledger.state().minimum,
            upgrade: book.commitment(order.active().rules).unwrap(),
            producer,
        };
        let funding = funded.then(|| {
            (
                parent
                    .ledger
                    .ledger()
                    .mining_grant(SENDER)
                    .unwrap()
                    .unwrap()
                    .id,
                ScoreRows::regular(shape.item_count(), 1),
                terms.authority_policy(),
            )
        });
        let root = merkle_root_iter(result_ids.iter().copied());
        let build = |body: Vec<u8>, root: Hash| BlockInput {
            header: wire(
                &order,
                order.active(),
                &journal,
                close,
                Some((shape.item_count(), root)),
                &body,
                &raw,
                funding,
            ),
            body,
            payloads: BTreeMap::from([(payload, raw.clone())]),
        };
        let unchanged = node.tip().release;
        let original_ledger = parent.ledger.state().clone();
        let original_windows = parent.windows.len();
        // Only the last row's inner coordinates, only the last claim, and
        // only the aggregate item root respectively. All outer bindings are rebuilt.
        let mut wrong_row = body.clone();
        wrong_row[row_offset + last_position + 8] ^= 1;
        let mut wrong_credit = body.clone();
        wrong_credit[credit_offset] ^= 1;
        let mut invalid = vec![
            (build(wrong_row, root), "item position"),
            (build(wrong_credit, root), "accepted edit"),
            (build(body.clone(), [98; 32]), "item root"),
        ];
        let mut sampled = None;
        if let Some((offset, id)) = last_history {
            let mut wrong_history = body.clone();
            let id_offset = row_offset + offset;
            wrong_history[id_offset..id_offset + 4]
                .copy_from_slice(&u32::from(id == 0).to_le_bytes());
            *result_ids.last_mut().unwrap() = h(
                HashContext::ExamResult,
                &[
                    &[3, 0][..],
                    &draw_id,
                    &model_ids[0],
                    &model_ids[1],
                    &wrong_history[row_offset + last_position..],
                ]
                .concat(),
            );
            let new_root = merkle_root_iter(result_ids.iter().copied());
            sampled = Some(build(wrong_history, new_root));
        }
        if funded {
            for adjustment in [-1, 1] {
                let mut input = build(body.clone(), root);
                let mut header = HeaderEnvelope::decode_bounded(&input.header, &parent.rules.order)
                    .unwrap()
                    .fields()
                    .clone();
                header.bond = header.bond.checked_add_signed(adjustment).unwrap();
                input.header = mine(header, &order);
                invalid.push((input, "score mode or liability"));
            }
        }
        for (input, message) in invalid {
            let error = run(&node, &order, &parent, &input)
                .err()
                .expect("bad landing");
            assert!(format!("{error:?}").contains(message), "{error:?}");
            assert_eq!(node.tip().release, unchanged);
            assert_eq!(parent.ledger.state(), &original_ledger);
            assert_eq!(parent.windows.len(), original_windows);
            let id = HeaderEnvelope::decode_bounded(&input.header, &parent.rules.order)
                .unwrap()
                .id();
            assert!(!node.staged(id));
        }
        // A changed history ID that still parses replays. The full private
        // check returns the canonical proof of that row, which the public
        // verifier upholds before staging records it.
        if let Some(input) = sampled {
            let candidate = run(&node, &order, &parent, &input).unwrap();
            let header = candidate.block.header();
            let panel = candidate.panel.as_ref().unwrap();
            let params = &candidate.state.rules.order;
            let all = items::CheckPlan::All;
            let proof = panel
                .private_check(header, &node.env, params, &all, 0, memory())
                .unwrap()
                .expect("sampled fault");
            let index = crate::node::policy1::verdict::confirm_sampled(
                panel,
                header,
                &proof,
                &node.env,
                memory(),
            )
            .unwrap();
            assert_eq!(index as u64 + 1, shape.item_count());
        }
        use crate::node::policy1::panel_memory::{ScoreReservation, reservations};

        let (checked, reservations) =
            reservations::measure(|| run(&node, &order, &parent, &build(body, root)));
        let checked = checked.unwrap();
        if funded {
            assert!(
                reservations
                    .charge(ScoreReservation::GeneratedHistoryJob)
                    .max_bytes
                    > 0,
                "missing GeneratedHistoryJob reservation"
            );
        }
        let header = checked.block.header();
        let panel = checked.panel.unwrap();
        assert_eq!(panel.root(), root);
        assert_eq!(panel.item_count(), shape.item_count());
        let endpoint_work: u128 = models
            .iter()
            .map(|model| {
                items::cost(model, &jobs).unwrap()
                    + limits::outcome_work(&parent.rules, schedule, model.config(), effective)
                        .unwrap()
            })
            .sum();
        let budget = &checked.state.budget;
        // The edit writes one chunk in each of three tensors.
        assert_eq!(budget.positions, 3);
        assert_eq!(budget.position_work, 3 * POSITION_COST);
        assert_eq!(budget.regular_work, endpoint_work);
        assert_eq!(budget.auxiliary_work, 0);
        assert_eq!(budget.auxiliary_check_work, 0);
        assert_eq!(panel.work, endpoint_work + 3 * POSITION_COST);
        assert_eq!(checked.state.score_work, panel.work);
        assert_eq!(
            panel.active.as_ref().unwrap().observations.len(),
            usize::from(funded)
        );
        let proof = panel
            .proof(checked.block.id(), (shape.item_count() - 1) as usize)
            .unwrap();
        assert_eq!(
            panel.authenticate(header, &proof).unwrap() as u64,
            shape.item_count() - 1
        );
        assert_eq!(checked.state.receipts.as_slice(), journal.receipts());
        let (reward, tips) = journal.score_exposure();
        let share = reward / 8;
        let h = header.height;
        let maturity = h + parent.rules.order.value(7, "Maturity") as u64;
        let final_ledger = checked.state.ledger.ledger();
        assert_eq!(
            final_ledger.account(RECIPIENT).unwrap().unwrap().balance,
            TRANSFER
        );
        assert_eq!(header.last_target, order.demand().unwrap());
        assert_eq!(header.gain, gain);
        assert_eq!(checked.state.ledger.improvements(), 1);
        assert_eq!(
            checked.state.ledger.state().minimum,
            original_ledger.minimum
        );
        assert_eq!(
            checked.state.ledger.state().supply,
            original_ledger.supply - checked.state.receipts[0].fee_burned + nacre_rewards::BLOCK_PAY + reward
        );
        let author_award = reward - share;
        let producer_award = nacre_rewards::BLOCK_PAY + share + tips;
        assert_eq!(
            final_ledger.immature_credits(SENDER).unwrap()[&maturity],
            author_award + if funded { producer_award } else { 0 }
        );
        if funded {
            let previous = parent
                .ledger
                .ledger()
                .mining_grant(SENDER)
                .unwrap()
                .unwrap();
            let current = final_ledger.mining_grant(SENDER).unwrap().unwrap();
            assert_eq!(current.locked, header.bond);
            assert_eq!(current.free + header.bond, previous.free);
        } else {
            assert_eq!(header.bond, 0);
            assert_eq!(
                final_ledger.immature_credits(PRODUCER).unwrap()[&maturity],
                producer_award
            );
        }
    }
}
