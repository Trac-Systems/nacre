mod sibling_prefix {
    use super::super::*;
    use crate::node::policy1::{
        row::RowLayout,
        trial::{Anchor, FrozenTrial},
    };
    use crate::{BlockVersion, CheckedBody, HeaderEnvelope, ScoreAuthority};
    use nacre_codec::{ListProof, VarU64, merkle_root};
    use nacre_ledger::{
        AccountSigningContext, AuthorityContent, CompactFiling, Signer, score_signing_message,
    };
    use nacre_rules::{
        PoolCommitments,
        admission::{CommitmentCore, EnrollmentContext, stamp_passes},
        grants::ScoreRows,
        outcome::{Plan, Registry},
        trials::{RevealCore, TrainingVersion, hiding_preimage_for},
    };

    const ACTIVE: BlockVersion = BlockVersion::Active;
    const TRAINING: TrainingVersion = TrainingVersion::Active;
    const SCORE: Exponents = Exponents {
        score: 6,
        data: 6,
        positions: 6,
        registration: 6,
    };
    const PRODUCER: Hash = [72; 32];
    const REPORTER: Hash = [71; 32];
    const FREE: u128 = tiny_genesis::FIRST_SCORE_BOND;
    const COMPARISONS: u64 = 23;

    struct Case {
        node: Node,
        order: BlockHistory,
        parent: Snapshot<Fixture>,
        frozen: Arc<FrozenTrial>,
        trial: crate::TrialProof,
        view: Hash,
        draw: nacre_exam::Draw<Fixture>,
        payload: Vec<u8>,
        opening: RevealCore,
        model: Manifest,
        after: Manifest,
        loss: [u64; 2],
    }

    fn active_rules(
        prepared: &ParameterTable,
        genesis: &nacre_rules::RuleSet,
        registry: &Registry,
        catalog: &nacre_exam::Catalog<Fixture>,
    ) -> (Arc<Rules>, crate::ActiveRules, nacre_exam::Catalog<Fixture>) {
        use crate::parameters::profile::HistoricalDefinitions;
        use nacre_rules::GenesisDocuments;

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
        let mut definition = genesis.clone();
        definition.predecessor = genesis.hash();
        definition.parameters = table.hash();
        let mut pool = tiny_genesis::objects()
            .get("Pool", &genesis.pool)
            .unwrap()
            .wire()
            .to_vec();
        pool[..5].copy_from_slice(&[3, 0, 0, 1, 0]);
        pool.extend(registry.encode_extension().unwrap());
        let suites = tiny_genesis::objects()
            .get("Suites", &genesis.guards)
            .unwrap()
            .wire();
        let pins = PoolCommitments::from_policy1_raw(&pool, suites, registry).unwrap();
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
        let mut rules = Rules::project(prepared, Some(terms)).unwrap();
        rules.order = order.clone();
        rules.table = table;
        let active = crate::ActiveRules {
            fork: 0,
            rules: definition.hash(),
            parameters: order,
            pool: definition.pool,
            guards: definition.guards,
        };
        let catalog = catalog
            .rebind_policy1(
                nacre_exam::CatalogPins {
                    pool: definition.pool,
                    ..catalog.pins()
                },
                &pool,
                suites,
                nacre_exam::Policy1::new(Arc::new(registry.clone()), Arc::default()),
            )
            .unwrap();
        (Arc::new(rules), active, catalog)
    }

    fn ordinary_header(
        order: &BlockHistory,
        active: &crate::ActiveRules,
        model: Hash,
    ) -> BlockHeader {
        let empty = merkle_root(&[] as &[Hash]);
        BlockHeader {
            network: order.network(),
            fork: active.fork,
            genesis: order.genesis_id(),
            height: order.height() + 1,
            parent: order.tip_id(),
            time_ms: order.median_at(order.height()).unwrap() + 1,
            work: order.next_work().unwrap(),
            producer: PRODUCER,
            rules: active.rules,
            parameters: active.parameters.hash(),
            pool: active.pool,
            guards: active.guards,
            model,
            state: [0; 32],
            tx_count: 0,
            tx_root: empty,
            witness_root: empty,
            receipt_root: empty,
            item_count: 0,
            item_root: empty,
            gain: 0,
            last_target: order.last_target(),
            improvements: 0,
            body_id: [0; 32],
            package_bytes: 7,
            part_root: [0; 32],
            bond: 0,
            score_auth: None,
            nonce: 0,
        }
    }

    fn mine(mut header: BlockHeader, order: &BlockHistory) -> HeaderEnvelope {
        let key = order.next_work_key().unwrap();
        loop {
            let envelope = HeaderEnvelope::new(ACTIVE, header.clone());
            match envelope.verify_work(&key) {
                Ok(()) => return envelope,
                Err(Error::InvalidValue("block puzzle")) => header.nonce += 1,
                Err(error) => panic!("test work: {error}"),
            }
        }
    }

    fn append(
        order: &mut BlockHistory,
        active: &crate::ActiveRules,
        model: Hash,
        transition: bool,
    ) {
        let envelope = mine(ordinary_header(order, active, model), order);
        let next = order
            .stage_envelope(envelope, transition.then_some(active.clone()), None)
            .unwrap();
        let mut checked = order
            .check_body(
                &next,
                if transition {
                    CheckedBody::Transition
                } else {
                    CheckedBody::Ordinary
                },
            )
            .unwrap();
        checked.next_capacity = SCORE;
        order.push_checked(checked).unwrap();
    }

    fn authority(core: &[u8], purpose: SigningPurpose, terms: SettlementParameters) -> Vec<u8> {
        let key = key();
        let signer = AccountSigningContext::from_training_core(
            net(),
            purpose,
            purpose.signer_role(),
            SENDER,
            core,
            TRAINING,
        )
        .unwrap();
        AuthorityContent {
            signer: Signer::Master,
            initial: None,
            proof: Proof::new(vec![key.sign(signer.message()).unwrap()]).unwrap(),
        }
        .to_nbe(terms.authority_policy().caps)
        .unwrap()
    }

    fn signed_native(
        terms: SettlementParameters,
        actor: Hash,
        height: u64,
        limit: u64,
        action: &[u8],
    ) -> Vec<u8> {
        let mut core = vec![2, 0];
        net().network_id().encode(&mut core);
        0u32.encode(&mut core);
        actor.encode(&mut core);
        0u16.encode(&mut core);
        0u64.encode(&mut core);
        core.extend([0, 0]);
        1u128.encode(&mut core);
        0u128.encode(&mut core);
        limit.encode(&mut core);
        height.encode(&mut core);
        core.extend([0, 1]);
        core.extend(action);
        core.push(0);
        let purpose = SigningPurpose::Tx;
        let context = AccountSigningContext::from_transaction_core(
            net(),
            purpose,
            purpose.signer_role(),
            actor,
            &core,
            terms.authority_policy(),
        )
        .unwrap();
        let mut signed = vec![2, 0];
        signed.extend(core);
        Proof::new(vec![key().sign(context.message()).unwrap()])
            .unwrap()
            .encode(&mut signed);
        signed.push(0);
        signed
    }

    fn fixture(dir: &Temp, expected: Option<Hash>, level: u8) -> Case {
        let node = dir.current_node();
        let mut parent = (*node.tip()).clone();
        let model = node.model().unwrap().manifest().clone();
        let prior = ParameterTable::private_tiny();
        let genesis = tiny_genesis::genesis(&prior);
        let registry = Registry::new(
            Registry::launch()
                .families()
                .iter()
                .map(|family| nacre_rules::outcome::Family {
                    enabled: family.id == 0,
                    ..*family
                })
                .collect(),
        )
        .unwrap();
        let mut levels = vec![0; 32];
        levels[0] = level;
        let plan = Plan::new(&registry, if level == 0 { 0 } else { 2 }, levels).unwrap();
        let (rules, active, catalog) =
            active_rules(&prior, &genesis.rules, &registry, parent.exams.active());
        let mut order = node.prefix(parent.release.block_id).unwrap();
        append(&mut order, &active, model.model_hash(), true);
        append(&mut order, &active, model.model_hash(), false);
        let anchor = Release::new(
            order.network(),
            0,
            order.tip_id(),
            Point {
                height: order.height(),
                model: model.model_hash(),
            },
        )
        .unwrap();
        let (trial, start) = order.opening().unwrap();
        let frozen = FrozenTrial::open(
            &Anchor {
                net: start.context.net,
                id: anchor.block_id,
                height: anchor.point.height,
                last_reset: 1,
                last_transition: 1,
                rules: active.rules,
                order: &rules.order,
                table: &rules.table,
                pool: active.pool,
                registry: &registry,
                plan: &plan,
                capacity: SCORE,
            },
            false,
        )
        .unwrap()
        .unwrap();
        let settle = |height, ledger: Ledger| {
            let mut state = parent.ledger.state().clone();
            state.ledger = ledger.root();
            state.supply = ledger.outstanding().unwrap();
            SettledLedger::from_state(height, 0, state, ledger).unwrap()
        };
        let author = SENDER;
        let mut ledger = Ledger::new();
        let mut account = Account::with_balance(FREE + 10_000_000);
        account.auth = Some(AuthRule::Single(Box::new(key().public_key().unwrap())));
        ledger
            .insert(
                LedgerKey::Account(author),
                LedgerLeaf::Account(Box::new(account.clone())),
            )
            .unwrap();
        ledger
            .insert(
                LedgerKey::Account(REPORTER),
                LedgerLeaf::Account(Box::new(account.clone())),
            )
            .unwrap();
        ledger
            .insert(
                LedgerKey::Account(PRODUCER),
                LedgerLeaf::Account(Box::new(account)),
            )
            .unwrap();
        let setup_parent = settle(1, ledger);
        let mut setup = setup_parent
            .begin_height(
                &rules.terms,
                BlockContext {
                    net: net(),
                    genesis: order.genesis_id(),
                    parent: order.id_at(1).unwrap(),
                    pool: active.pool,
                    kind: BlockKind::Ordinary(attempt(net(), order.trial_at(2).unwrap())),
                },
            )
            .unwrap();
        let grant_tx = signed_native(
            rules.terms,
            PRODUCER,
            2,
            500_000,
            &tiny_genesis::mining_grant_action(FREE),
        );
        let tx =
            SignedTx::read(&mut Reader::new(&grant_tx), rules.terms.authority_policy()).unwrap();
        setup.include_transaction(&tx.request(net(), 1)).unwrap();
        setup.execute_mining_grant().unwrap();
        assert_eq!(setup.receipts()[0].outcome, Outcome::Success);
        let anchor_ledger = settle(2, setup.ledger().clone());
        let attempt = attempt(net(), trial);
        let mut journal = anchor_ledger
            .begin_height(
                &rules.terms,
                BlockContext {
                    net: net(),
                    genesis: order.genesis_id(),
                    parent: order.tip_id(),
                    pool: active.pool,
                    kind: BlockKind::Ordinary(attempt),
                },
            )
            .unwrap();
        let limits = rules.scaled_limits(SCORE);
        let payload = tiny_genesis::model_edit(&model, 0, 0.25, false);
        let declared = payload.declaration(anchor.point.height, &limits).unwrap();
        let declaration = declared.encode(&limits).unwrap();
        let payload = payload.encode(&limits).unwrap();
        let payload_id = h(HashContext::EditPayload, &payload);
        let salt = [4; 32];
        let (fee, bits) = frozen
            .registration()
            .terms(start.context, declared.uses.len() as u128, false)
            .unwrap();
        let mut commit = CommitmentCore {
            context: start.context,
            rules: active.rules,
            pool: active.pool,
            author,
            payer: author,
            hidden: h(
                HashContext::CommitHide,
                &hiding_preimage_for(start.context, author, salt, payload_id, TRAINING),
            ),
            bounty: None,
            expected,
            declaration: &declaration,
            fee,
            stamp: 0,
        };
        let mut raw = loop {
            let wire = commit.wire_for(TRAINING);
            if stamp_passes(&wire, bits) {
                break wire;
            }
            commit.stamp += 1;
        };
        let core_len = raw.len();
        let signed = authority(&raw, SigningPurpose::CommitSign, rules.terms);
        raw.extend(signed);
        raw.push(0);
        let mut r = Reader::new(&raw[core_len..]);
        let authority_bytes = VarU64::decode(&mut r).unwrap().0;
        let reg = body::Registration {
            raw: &raw,
            core: &raw[..core_len],
            parsed: commit,
            declaration: nacre_edit::Declaration::decode_registration_from(
                &mut Reader::new(&declaration),
                &limits,
            )
            .unwrap(),
            authority: r.take(authority_bytes as usize).unwrap(),
            sponsor: None,
            pledge: None,
        };
        let window = Window::start_outcome(
            Arc::clone(&frozen),
            anchor,
            journal.effective_parent(),
            limits,
            vec![],
            BTreeMap::new(),
        )
        .unwrap();
        let mut windows = BTreeMap::from([(trial.heights.a, Arc::new(window))]);
        let starts = BTreeMap::from([(trial.heights.a, start)]);
        let header = ordinary_header(&order, &active, model.model_hash());
        let (live, enrolled) = Window::enroll(
            &node.env,
            &rules,
            &header,
            &mut windows,
            EnrollmentContext {
                height: header.height,
                last_transition: 1,
                starts: &starts,
            },
            &[reg],
            &LiveRegistrations::default(),
            &mut journal,
        )
        .unwrap();
        assert_eq!(enrolled.len(), 1);
        let ledger = settle(trial.heights.b - 1, journal.ledger().clone());

        while order.height() < trial.heights.b - 1 {
            append(&mut order, &active, model.model_hash(), false);
        }
        let draw_input = order.draw_input().unwrap();
        let (delay, seed) = crate::DelayProof::generate(&draw_input, &rules.order).unwrap();
        let seed = seed.hash();
        let mut exams = ExamHistory::new(catalog);
        let view = exams
            .record_view(exam_trial(trial), &[], |_| panic!("empty View"))
            .unwrap();
        let draw = view.draw_with_plan(seed, &plan).unwrap();
        let mut source = Source;
        let job = scoring::Job::load(&draw, view, 0, &mut source).unwrap();
        let view = view.view().hash();
        let opening = RevealCore {
            context: start.context,
            commit: h(HashContext::Commit, &raw),
            author,
            draw: draw.hash(),
            salt,
            payload: payload_id,
            length: payload.len() as u64,
            signals: 0,
        };
        let trial = crate::TrialProof {
            anchor: trial.anchor,
            start: trial.heights.a,
            trial: trial.heights.j,
            draw_height: draw_input.s,
            draw_block: draw_input.block_id,
            seed,
            delay,
        };
        // The layout is unchanged at each synthetic height in the price window.
        let service_work = model.config().service_work().unwrap();
        for _ in parent.release.point.height..order.height() {
            parent.services = service::append(service_work, &parent.services);
        }
        parent.release = Release::new(
            order.network(),
            0,
            order.tip_id(),
            Point {
                height: order.height(),
                model: model.model_hash(),
            },
        )
        .unwrap();
        parent.ledger = ledger;
        parent.rules = rules;
        parent.windows = windows;
        parent.live_registrations = live;
        parent.trial_exams.insert(trial.start, Arc::new(exams));

        // The capacity history is synthetic. The edits, delay, signatures,
        // paths, manifests, scorer and settlement below use the real validators.
        let mut cap = parent.rules.order.capacity();
        cap.down = 1;
        cap.up = 2;
        cap.window = 2;
        cap.finality = 0;
        parent.capacity = CapacityController::new(cap).unwrap();
        for height in 1..=12 {
            let _ = parent
                .capacity
                .check_height(
                    parent.parent_delivery,
                    height,
                    Delivery {
                        score_work: u128::MAX,
                        positions: u128::MAX,
                        bytes: u128::MAX,
                        registrations: u128::MAX,
                        ..Delivery::default()
                    },
                )
                .unwrap();
        }
        assert_eq!(parent.capacity.exponents(), SCORE);
        let envelope = replay::score_envelope(&parent, SCORE, SCORE, 0).unwrap();
        let landing = parent.windows[&trial.start]
            .landing_limits(&parent, &model, 0, envelope)
            .unwrap();
        let ([_, after], _) = parent.windows[&trial.start]
            .preview(
                &node.env,
                &parent,
                opening.commit,
                &payload,
                landing,
            )
            .unwrap();
        let loss = [&model, &after].map(|manifest| {
            let endpoint = scoring::Endpoint::load(&node.env.store, manifest).unwrap();
            job.run(&endpoint, 0, None).unwrap().value
        });
        Case {
            node,
            order,
            parent,
            frozen,
            trial,
            view,
            draw,
            payload,
            opening,
            model,
            after,
            loss,
        }
    }

    #[derive(Clone, Copy)]
    enum Change {
        None,
        Before,
        After,
        Draw,
        /// The named row's histories and both values.
        Guard(&'static [u32], [u64; 2]),
    }

    impl Case {
        fn attest(&self, mut header: BlockHeader, rows: ScoreRows) -> BlockHeader {
            let terms = self.parent.rules.terms;
            let grant = self
                .parent
                .ledger
                .ledger()
                .mining_grant(PRODUCER)
                .unwrap()
                .unwrap()
                .id;
            let message = score_signing_message(
                net(),
                &HeaderEnvelope::new(ACTIVE, header.clone()).encode_to_vec()
                    [..crate::HEADER_PREFIX_BYTES],
                &grant,
                terms.authority_policy(),
                rows,
            )
            .unwrap();
            let mut signature = grant.to_vec();
            signature.extend(tiny_genesis::mining_key().sign(&message).unwrap().to_nbe().unwrap());
            header.score_auth = Some(ScoreAuthority::new(signature).unwrap());
            header
        }

        fn sibling(
            &self,
            comparisons: u64,
            index: u64,
            unequal: bool,
            change: Change,
        ) -> (BlockInput, Vec<u8>, Vec<u8>) {
            let terms = self.parent.rules.terms;
            let schedule = self.frozen.schedule();
            let comparison_at = index / schedule.rows() + 1;
            let position = index % schedule.rows();
            let mut opening = self.opening;
            if matches!(change, Change::Draw) {
                opening.draw = [88; 32];
            }
            let mut after = self.after.model_hash();
            if matches!(change, Change::After) {
                after = [89; 32];
            }
            let mut body = vec![7, 0, 0, 0, 0, 1];
            self.trial.anchor.encode(&mut body);
            self.trial.start.encode(&mut body);
            self.trial.trial.encode(&mut body);
            self.trial.draw_height.encode(&mut body);
            self.trial.draw_block.encode(&mut body);
            self.trial.seed.encode(&mut body);
            self.view.encode(&mut body);
            opening.draw.encode(&mut body);
            self.trial.delay.encode(&mut body);
            merkle_root(&vec![opening.commit; comparisons as usize]).encode(&mut body);
            VarU64(comparisons).encode(&mut body);
            let reveal = opening.wire_for(TRAINING);
            let signature = authority(&reveal, SigningPurpose::RevealSign, terms);
            let suffix = [7; 13];
            let suffix_id = h(HashContext::EditPayload, &suffix);
            let suffix_reveal = RevealCore {
                payload: suffix_id,
                length: suffix.len() as u64,
                ..opening
            }
            .wire_for(TRAINING);
            for comparison in 1..=comparisons {
                body.extend(if comparison == 1 {
                    &reveal
                } else {
                    &suffix_reveal
                });
                body.extend(&signature);
                body.extend([0; 24]);
                if comparison == 1 { after } else { [90; 32] }.encode(&mut body);
            }
            let ordinals = std::array::from_fn::<_, 1544, _>(|i| self.draw.items()[i].ordinal);
            let layout = RowLayout::new(ACTIVE, Some(schedule), &ordinals).unwrap();
            let count = schedule.rows() * comparisons;
            VarU64(count).encode(&mut body);
            let mut leaves = Vec::new();
            let mut selected = Vec::new();
            let mut before = self.model.model_hash();
            if matches!(change, Change::Before) {
                before = [91; 32];
            }
            let mut next = after;
            let history = if position >= 1544 {
                let bands = schedule.bands();
                let band = bands[bands.partition_point(|band| band.first() <= position) - 1];
                vec![0; if band.factor() == 126 { 8192 } else { 1 }]
            } else {
                Vec::new()
            };
            for comparison in 1..=comparisons {
                for pos in 0..schedule.rows() {
                    let kind = if pos < 1544 {
                        self.draw.items()[pos as usize].row.kind
                    } else {
                        25
                    };
                    let checks = match kind {
                        9 | 15 => &[0][..],
                        16 => &[0, 0],
                        _ => &[],
                    };
                    let ids = match kind {
                        25 if pos == position => history.as_slice(),
                        17..=25 => &[0],
                        _ => &[],
                    };
                    let mut values = [0; 2];
                    if pos == 0 && comparison == 1 {
                        values = self.loss;
                        if unequal {
                            values[1] ^= 1;
                        }
                    }
                    let (ids, values) = match change {
                        Change::Guard(ids, values)
                            if comparison == comparison_at && pos == position =>
                        {
                            (ids, values)
                        }
                        _ => (ids, values),
                    };
                    let offset = body.len();
                    layout
                        .write_row(
                            &mut body,
                            comparison,
                            pos,
                            values.map(|value| (value, checks)),
                            [ids; 2],
                        )
                        .unwrap();
                    let row = &body[offset..];
                    if comparison == comparison_at && pos == position {
                        selected.extend(row);
                    }
                    leaves.push(h(
                        HashContext::ExamResult,
                        &[&[3, 0][..], &opening.draw, &before, &next, row].concat(),
                    ));
                }
                before = next;
                next = [90; 32];
            }
            let path = ListProof::build(&leaves, index).unwrap();
            let pkg = [
                &body[..],
                &self.payload,
                &suffix.repeat((comparisons - 1) as usize),
            ]
            .concat();
            let mut header = ordinary_header(&self.order, self.order.active(), after);
            header.item_count = count;
            header.item_root = merkle_root(&leaves);
            header.package_bytes = pkg.len() as u64;
            header.body_id = h(HashContext::BlockBody, &body);
            header.part_root = merkle_root(&pkg.chunks(1_048_576).collect::<Vec<_>>());
            header.bond = terms
                .mining
                .required(self.parent.ledger.next_improvement_subsidy().unwrap(), 0)
                .unwrap();
            let header = self.attest(header, ScoreRows::regular(schedule.rows(), comparisons));
            let header = mine(header, &self.order);
            let wire = [
                &[1, 0][..],
                &header.id(),
                &leaves[index as usize],
                &path.encode_to_vec(),
            ]
            .concat();
            let mut payloads = BTreeMap::from([(opening.payload, self.payload.clone())]);
            if comparisons > 1 {
                payloads.insert(suffix_id, suffix.to_vec());
            }
            let input = BlockInput {
                header: header.encode_to_vec(),
                body,
                payloads,
            };
            (input, wire, selected)
        }

        fn execute(
            &self,
            parent: &Snapshot<Fixture>,
            input: &BlockInput,
            compact: &[u8],
            limit: u64,
            budget: u128,
            memory: Option<u128>,
        ) -> Result<(nacre_ledger::Receipt, Option<Verdict>, u128, u128)> {
            let terms = parent.rules.terms;
            let height = self.order.height() + 1;
            let signed = signed_native(
                terms,
                REPORTER,
                height,
                limit,
                &[&[55][..], compact].concat(),
            );
            let tx = SignedTx::read(&mut Reader::new(&signed), terms.authority_policy()).unwrap();
            let mut journal = parent.ledger.begin_height(
                &terms,
                BlockContext {
                    net: net(),
                    genesis: self.order.genesis_id(),
                    parent: self.order.tip_id(),
                    pool: self.order.active().pool,
                    kind: BlockKind::Ordinary(attempt(net(), self.order.opening().unwrap().0)),
                },
            )?;
            let included = journal.include_transaction(&tx.request(net(), 1))?;
            let dispatch = included.intrinsic() + 1000;
            assert_eq!(dispatch, 2000 + 16 * signed.len() as u64);
            let id = HeaderEnvelope::decode_framed(&input.header).unwrap().id();
            let lookback = BTreeMap::from([(id, input)]);
            let mut reads = Vec::new();
            let mut capacity_wait = None;
            let mut source = Source;
            let mut checks = replay::ArchivedFiling {
                archived: &self.node.inputs,
                lookback: Some(&lookback),
                reads: &mut reads,
                inspection_reads: None,
                capacity_wait: &mut capacity_wait,
                filing: filing::Filing {
                    scoring_memory: capacity::MemoryAllowance::new(memory),
                    env: &self.node.env,
                    order: &self.order,
                    parent,
                    source: &mut source,
                    replacement: None,
                    work: 0,
                    budget,
                    check_work: 0,
                    claim: None,
                    verdict: None,
                    local_failure: None,
                },
            };
            let original = journal.ledger().root();
            if let Err(error) = checks.execute(&mut journal, &terms) {
                assert_eq!(journal.ledger().root(), original);
                assert!(journal.receipts().is_empty());
                assert!(checks.filing.verdict.is_none());
                return Err(error);
            }
            let receipt = journal.receipts()[0].clone();
            let verdict = checks.filing.verdict.map(|(_, _, v)| v);
            let free = journal.ledger().mining_grant(PRODUCER)?.unwrap().free;
            let credits = journal.ledger().immature_credits(REPORTER)?;
            if verdict.as_ref().is_some_and(|v| v.upheld) {
                let mut fresh = HeaderEnvelope::decode_framed(&input.header)?
                    .fields()
                    .clone();
                let bond = fresh.bond;
                let (share, _) = terms.mining.split_loss(bond).unwrap();
                let unlock = terms.mining.award_unlock(height).unwrap();
                assert_eq!(credits, BTreeMap::from([(unlock, share)]));
                assert_eq!(free, 0);
                fresh.state = [93; 32];
                let rows = self.frozen.schedule().rows();
                let rows = ScoreRows::regular(rows, fresh.item_count / rows);
                let fresh = self.attest(fresh, rows);
                let raw = HeaderEnvelope::new(ACTIVE, fresh.clone()).encode_to_vec();
                let verify_fresh_lock = |post: &Ledger| {
                    nacre_ledger::verify_mining_score_rows(
                        parent.ledger.ledger(),
                        post,
                        net(),
                        &raw[..crate::HEADER_PREFIX_BYTES],
                        fresh.score_auth.as_ref().unwrap().as_slice(),
                        terms.authority_policy(),
                        rows,
                    )
                };
                assert!(verify_fresh_lock(parent.ledger.ledger()).is_ok());
                assert!(verify_fresh_lock(journal.ledger()).is_err());
            } else {
                assert!(credits.is_empty());
            }
            Ok((receipt, verdict, free, checks.filing.work))
        }
    }

    #[test]
    fn active_scored_sibling_uses_frozen_envelope() {
        let _work = crate::work::test_work();
        let dir = Temp::new();
        let mut case = fixture(&dir, None, 1);
        assert!(case.frozen.schedule().rows() > crate::shape::STORED_ROWS);
        let parent = case.parent.release.block_id;
        case.node.cursors.insert(parent, case.order.clone());
        case.node.nodes.insert(
            parent,
            Entry {
                block: None,
                filing_inputs: Vec::new(),
                proposal_count: 0,
                state: Arc::new(case.parent.clone()),
                panel: None,
                children: Vec::new(),
                #[cfg(windows)]
                detached: Default::default(),
                #[cfg(windows)]
                detached_ancestor: None,
            },
        );
        let (input, wire, _) = case.sibling(2, 0, true, Change::None);
        let id = HeaderEnvelope::decode_framed(&input.header).unwrap().id();
        assert_eq!(case.node.retain_sibling(input.clone()).unwrap(), id);
        let retained = case.node.inputs.load(&id).unwrap();
        assert_eq!(retained.header, input.header);
        assert_eq!(retained.body, input.body);
        assert_eq!(retained.payloads, input.payloads);

        let compact = CompactFiling::decode_exact(&wire).unwrap();
        let path = ListProof::decode_exact(compact.path).unwrap();
        let target =
            filing::compact_target(&case.node.env, &case.order, &case.parent, None, compact)
                .unwrap();
        let (_, sibling) = filing::Claim::read_compact(
            &case.node.env,
            &case.order,
            &case.parent,
            &retained,
            target,
            &path,
            &mut Source,
            capacity::MemoryAllowance::new(Some(u128::MAX)),
        )
        .unwrap();
        assert_eq!(sibling.draw, case.draw.hash());
    }

    #[test]
    fn active_filing_binds_and_scores_only_the_named_prefix() {
        let fixture_work = crate::work::test_work();
        let dir = Temp::new();
        let case = fixture(&dir, None, 0);
        drop(fixture_work);
        let resolve = |input: &BlockInput, wire: &[u8]| {
            case.execute(
                &case.parent,
                input,
                wire,
                400_000,
                u128::MAX,
                Some(u128::MAX),
            )
            .unwrap()
        };
        for unequal in [false, true] {
            let (input, wire, row) = case.sibling(COMPARISONS, 0, unequal, Change::None);
            let (receipt, verdict, free, work) = resolve(&input, &wire);
            let verdict = verdict.unwrap();
            assert_eq!(receipt.outcome, Outcome::Success);
            assert_eq!(verdict.upheld, unequal);
            assert_eq!(&verdict.proof[..2], &[3, 0]);
            assert_eq!(&verdict.proof[34..34 + row.len()], row);
            assert_eq!(&verdict.proof[34 + row.len()..], &wire[66..]);
            let header = HeaderEnvelope::decode_framed(&input.header).unwrap();
            assert_eq!(free, FREE - if unequal { header.fields().bond } else { 0 });
            assert!(work > 0);
        }

        for change in [Change::Before, Change::After, Change::Draw] {
            let (input, wire, _) = case.sibling(COMPARISONS, 0, true, change);
            let (receipt, verdict, free, work) = resolve(&input, &wire);
            assert_eq!(receipt.outcome, Outcome::Reverted(0));
            assert!(verdict.is_none());
            assert_eq!((free, work), (FREE, 0));
        }
        let (input, mut wire, _) = case.sibling(1, 0, true, Change::None);
        wire[34] ^= 1;
        assert_eq!(resolve(&input, &wire).0.outcome, Outcome::Reverted(0));
        let (input, wire, _) = case.sibling(
            COMPARISONS,
            case.frozen.schedule().rows(),
            false,
            Change::None,
        );
        assert_eq!(resolve(&input, &wire).0.outcome, Outcome::Reverted(0));
        let (mut input, wire, _) = case.sibling(COMPARISONS, 0, false, Change::None);
        input
            .payloads
            .remove(&h(HashContext::EditPayload, &[7; 13]))
            .unwrap();
        assert!(matches!(
            case.execute(
                &case.parent,
                &input,
                &wire,
                400_000,
                u128::MAX,
                Some(u128::MAX)
            ),
            Err(Failure::Pending)
        ));
    }

    /// The CLI signs `55 ‖ Filing 1` on a policy-1
    /// parent. The review authenticates the sibling, regenerates the full
    /// ItemDispute 3 from the authenticated row, requires the signed action
    /// to be the one derived from it and reports the full proof length.
    #[test]
    fn policy_one_filing_passes_review_with_the_full_proof() {
        let _work = crate::work::test_work();
        let dir = Temp::new();
        let case = fixture(&dir, None, 0);
        let terms = case.parent.rules.terms;
        let policy = terms.authority_policy();
        let height = case.order.height() + 1;
        let expected = At {
            network: net().network_id(),
            fork: net().fork_id(),
            height: case.order.height(),
            block_id: case.order.tip_id(),
        };
        let review = |input: &BlockInput, action: &[u8]| {
            let signed = signed_native(
                terms,
                REPORTER,
                height,
                400_000,
                &[&[55][..], action].concat(),
            );
            let signed = SignedTx::read(&mut Reader::new(&signed), policy).unwrap();
            let tx = nacre_ledger::UnsignedTx::read(signed.core, policy).unwrap();
            let target = HeaderEnvelope::decode_framed(&input.header).unwrap().id();
            case.node.review_filing_on(
                &case.order,
                &case.parent,
                expected,
                &tx,
                None,
                |id| {
                    assert_eq!(*id, target);
                    Ok(input.clone())
                },
            )
        };
        let grant = case
            .parent
            .ledger
            .ledger()
            .mining_grant(PRODUCER)
            .unwrap()
            .unwrap()
            .id;
        for (index, unequal) in [(0, false), (0, true), (1, false)] {
            let (input, wire, row) = case.sibling(1, index, unequal, Change::None);
            let header = HeaderEnvelope::decode_framed(&input.header).unwrap();
            let review = review(&input, &wire).expect("policy-1 filing review");
            assert_eq!(review.target, header.id());
            assert_eq!(
                (review.comparison, review.position, review.index),
                (1, index, index)
            );
            // 3:u16 ‖ block ‖ ItemResult 3 ‖ ListProof, not the 66 + path
            // bytes of the signed Filing.
            assert_eq!(review.proof_bytes, 34 + row.len() + wire.len() - 66);
            assert!(review.proof_bytes > wire.len());
            assert_eq!(
                (review.producer, review.bond),
                (PRODUCER, header.fields().bond)
            );
            assert_eq!((review.fee.payer, review.terms.grant), (REPORTER, grant));
            assert!(review.fee.reserve > 0 && review.terms.deposit > 0);
        }

        let (input, wire, _) = case.sibling(1, 0, true, Change::None);
        // A tampered result or path sibling no longer authenticates the row.
        for at in [34, wire.len() - 1] {
            let mut tampered = wire.clone();
            tampered[at] ^= 1;
            assert!(
                matches!(review(&input, &tampered), Err(Failure::Invalid(_))),
                "{at}"
            );
        }
        // A sibling committed to another endpoint or draw is refused.
        for change in [Change::Before, Change::After, Change::Draw] {
            let (input, wire, _) = case.sibling(1, 0, true, change);
            assert!(review(&input, &wire).is_err());
        }
        // The transaction framing delimits Filing 1, so a path of the wrong
        // length for the sibling's row count is what can reach the review:
        // one sibling too many for its count, or a count one above the
        // sibling's rows.
        let siblings = usize::from(wire[84]);
        assert_eq!(wire.len(), 85 + 32 * siblings);
        let mut deep = wire[..84].to_vec();
        VarU64(siblings as u64 + 1).encode(&mut deep);
        deep.extend(&wire[85..]);
        deep.extend([0; 32]);
        let mut counted = wire.clone();
        let count = u64::from_le_bytes(wire[76..84].try_into().unwrap());
        counted[76..84].copy_from_slice(&(count + 1).to_le_bytes());
        for action in [deep, counted] {
            assert!(review(&input, &action).is_err(), "{}", action.len());
        }
        // The policy-0 ItemDispute 2 form is not a policy-1 action at all.
        let header = HeaderEnvelope::decode_framed(&input.header).unwrap();
        let legacy = signed_native(
            terms,
            REPORTER,
            height,
            400_000,
            &[&[55, 2, 0][..], &header.id(), &wire[34..]].concat(),
        );
        assert!(SignedTx::read(&mut Reader::new(&legacy), policy).is_err());
    }

    #[test]
    fn preflights_both_bills_and_retries_nested_capacity() {
        let _work = crate::work::test_work();
        let dir = Temp::new();
        let case = fixture(&dir, None, 0);
        let (input, wire, _) = case.sibling(1, 0, false, Change::None);
        let run = |limit, budget, memory| {
            case.execute(&case.parent, &input, &wire, limit, budget, memory)
        };
        let (equal, _, _, work) = run(400_000, u128::MAX, Some(u128::MAX)).unwrap();
        let (wrong, wrong_wire, _) = case.sibling(1, 0, true, Change::None);
        let (mismatch, _, _, mismatch_work) = case
            .execute(
                &case.parent,
                &wrong,
                &wrong_wire,
                400_000,
                u128::MAX,
                Some(u128::MAX),
            )
            .unwrap();
        assert_eq!(work, mismatch_work);
        assert_eq!(equal.units + 3968, mismatch.units);
        let dispatch = equal.units - 64 * 2243;
        for limit in [
            dispatch - 1,
            dispatch,
            dispatch + 1,
            equal.units - 1,
            equal.units,
            mismatch.units - 1,
        ] {
            let (receipt, verdict, free, charge) = run(limit, 0, Some(u128::MAX)).unwrap();
            assert_eq!(
                (receipt.outcome, receipt.units),
                (Outcome::Exhausted(0), limit)
            );
            assert!(verdict.is_none());
            assert_eq!((free, charge), (FREE, 0));
        }
        assert!(matches!(
            run(mismatch.units, work - 1, Some(u128::MAX)),
            Err(Failure::Encoding(Error::InvalidValue("total work")))
        ));
        let exact = run(mismatch.units, work, Some(u128::MAX)).unwrap().0;
        assert_eq!((exact.outcome, exact.units), (equal.outcome, equal.units));
        assert_eq!(
            run(mismatch.units, work + 1, Some(u128::MAX)).unwrap().0,
            exact
        );
        assert!(matches!(
            run(mismatch.units, work, None),
            Err(Failure::CapacityPending(_))
        ));
        for stage in ["filing compact prefix", "filing score"] {
            for failure in replay::callback_tests::READ_FAILURES {
                failure.check(stage, || run(mismatch.units, work, Some(u128::MAX)));
            }
        }
        assert_eq!(run(mismatch.units, work, Some(u128::MAX)).unwrap().0, exact);
    }

    #[test]
    fn compact_route_recovers_a_row_over_65536_bytes() {
        let _work = crate::work::test_work();
        let dir = Temp::new();
        let mut case = fixture(&dir, None, 7);
        let band = case.frozen.schedule().bands()[1];
        let (input, wire, row) = case.sibling(1, band.first(), true, Change::None);
        assert!(row.len() > 65_536);
        assert!(wire.len() < 2133);
        let compact = CompactFiling::decode_exact(&wire).unwrap();
        let target =
            filing::compact_target(&case.node.env, &case.order, &case.parent, None, compact)
                .unwrap();
        let path = ListProof::decode_exact(compact.path).unwrap();
        let (claim, sibling) = filing::Claim::read_compact(
            &case.node.env,
            &case.order,
            &case.parent,
            &input,
            target,
            &path,
            &mut Source,
            capacity::MemoryAllowance::new(Some(u128::MAX)),
        )
        .unwrap();
        assert_eq!(
            (sibling.draw, sibling.before, sibling.after),
            (
                case.draw.hash(),
                case.model.model_hash(),
                case.after.model_hash(),
            )
        );
        let (cost, _) = claim.charge().unwrap();
        use nacre_scorer::cost::WorkCost;
        let expected = [&case.model, &case.after].map(|model| {
            let price = WorkCost::new(model.config()).unwrap();
            price.cold(model.stats().encoded_bytes).unwrap()
                + price.outcome_job(band.input_ids(), band.factor()).unwrap()
        });
        assert_eq!(cost, expected.into_iter().sum::<u128>());

        let tokenizer = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap();
        case.node.env.tokenizer = Some(Arc::new(nacre_text::Tokenizer::load(tokenizer).unwrap()));
        let (input, wire, _) = case.sibling(1, 1544, false, Change::None);
        let (receipt, verdict, _, _) = case
            .execute(
                &case.parent,
                &input,
                &wire,
                400_000,
                u128::MAX,
                Some(u128::MAX),
            )
            .unwrap();
        assert_eq!(receipt.outcome, Outcome::Success);
        assert!(verdict.unwrap().upheld);
    }

    #[test]
    fn migration_binds_the_candidate_at_comparison_zero() {
        use crate::node::policy1::{
            filing::{Form as TargetForm, Target},
            sibling::{Backing, Form, Framed},
        };
        let _work = crate::work::test_work();
        let dir = Temp::new();
        let case = fixture(&dir, None, 0);
        let rules = &case.parent.rules;
        // The activation preflight supplies these inputs to the filing path.
        let base = case.parent.trial_exams[&case.trial.start].active();
        let draw = base.migration_draw([11; 32]).unwrap();
        let draw_id = draw.hash();
        let schedule = draw.schedule().unwrap();
        assert_eq!(schedule.rows(), 1544);
        let models = [case.model.clone(), case.after.clone()];
        let [before, after] = models.each_ref().map(Manifest::model_hash);
        let transition = [12; 32];
        let mut body = vec![7, 0, 0, 0, 1];
        transition.encode(&mut body);
        body.push(0);
        VarU64(schedule.rows()).encode(&mut body);
        let ordinals = std::array::from_fn::<_, 1544, _>(|i| draw.items()[i].ordinal);
        let layout = RowLayout::new(ACTIVE, Some(schedule), &ordinals).unwrap();
        let job = scoring::Job::load_from(&draw, 0, &mut Source, |kind, ordinal, source| {
            base.load_problem(kind, ordinal, source)
        })
        .unwrap();
        let scores = models.each_ref().map(|model| {
            let endpoint = scoring::Endpoint::load(&case.node.env.store, model).unwrap();
            job.run(&endpoint, 0, None).unwrap().value
        });
        let leaves: Vec<_> = (0..schedule.rows())
            .map(|pos| {
                let kind = draw.items()[pos as usize].row.kind;
                let checks = match kind {
                    9 | 15 => &[0][..],
                    16 => &[0, 0],
                    _ => &[],
                };
                let history = if kind >= 17 { &[0][..] } else { &[] };
                let values = if pos == 0 { scores } else { [0, 0] };
                let offset = body.len();
                layout
                    .write_row(&mut body, 0, pos, values.map(|v| (v, checks)), [history; 2])
                    .unwrap();
                h(
                    HashContext::ExamResult,
                    &[&[3, 0][..], &draw_id, &before, &after, &body[offset..]].concat(),
                )
            })
            .collect();
        let mut header = ordinary_header(&case.order, case.order.active(), after);
        header.item_count = schedule.rows();
        header.item_root = merkle_root(&leaves);
        header.body_id = h(HashContext::BlockBody, &body);
        header.part_root = merkle_root(&[&body]);
        header.package_bytes = body.len() as u64;
        header.bond = rules.terms.mining.required(0, 0).unwrap();
        let envelope = mine(case.attest(header, ScoreRows::MIGRATION), &case.order);
        let raw_header = envelope.encode_to_vec();
        let path = ListProof::build(&leaves, 0).unwrap();
        let compact = [
            &[1, 0][..],
            &envelope.id(),
            &leaves[0],
            &path.encode_to_vec(),
        ]
        .concat();
        let target = Target::new(
            CompactFiling::decode_exact(&compact).unwrap(),
            None,
            TargetForm::Migration,
        )
        .unwrap();
        let framed = Framed::read(
            &body,
            envelope.fields(),
            rules,
            &BTreeMap::new(),
            body::BodyBounds {
                live: rules.order.capacity().wire_limits(SCORE, []),
                landing: None,
                max_edits: 0,
                migration: true,
            },
            Form::Migration {
                transition,
                draw: draw_id,
                candidate: after,
            },
            &BTreeMap::new(),
        )
        .unwrap();
        let sibling = framed
            .authenticate(
                &target,
                envelope,
                &raw_header,
                Backing {
                    net: net(),
                    ledger: &case.parent.ledger,
                    terms: rules.terms,
                    model: before,
                },
                |_| panic!("migration has no detached payloads"),
            )
            .unwrap();
        let memory = capacity::MemoryAllowance::new(Some(u128::MAX));
        let (claim, sibling) = filing::Claim::bind(
            &target,
            &path,
            sibling,
            &draw,
            draw_id,
            models,
            rules.terms,
            None,
            |_| Ok(job),
            None,
            memory,
            u128::MAX,
        )
        .unwrap();
        assert_eq!(target.comparison, 0);
        assert_eq!(
            (sibling.draw, sibling.before, sibling.after),
            (draw_id, before, after)
        );
        assert!(!sibling.improvement);
        assert!(!claim.check(&case.node.env).unwrap());
    }

    #[test]
    fn conditional_first_opening_and_pre_tx_authority() {
        let _work = crate::work::test_work();
        let unknown = [77; 32];
        let dir = Temp::new();
        let case = fixture(&dir, Some(unknown), 0);
        let (input, wire, _) = case.sibling(1, 0, true, Change::None);
        let (receipt, verdict, _, work) = case
            .execute(
                &case.parent,
                &input,
                &wire,
                400_000,
                u128::MAX,
                Some(u128::MAX),
            )
            .unwrap();
        assert_eq!((receipt.outcome, work), (Outcome::Reverted(0), 0));
        assert!(verdict.is_none());

        let dir = Temp::new();
        let case = fixture(&dir, Some(case.model.model_hash()), 0);
        let (input, wire, _) = case.sibling(1, 0, true, Change::None);
        let run = |parent| {
            case.execute(parent, &input, &wire, 400_000, u128::MAX, Some(u128::MAX))
                .unwrap()
        };
        assert_eq!(run(&case.parent).0.outcome, Outcome::Success);
        let mut rotated = case.parent.clone();
        let mut ledger = rotated.ledger.ledger().clone();
        let mut account = ledger.account(SENDER).unwrap().unwrap();
        account.auth = Some(AuthRule::Single(Box::new(
            tiny_genesis::mining_key().public_key().unwrap(),
        )));
        account.auth_epoch += 1;
        ledger.update_account(SENDER, account).unwrap();
        let mut state = rotated.ledger.state().clone();
        state.ledger = ledger.root();
        rotated.ledger =
            SettledLedger::from_state(rotated.ledger.height(), 0, state, ledger).unwrap();
        let (receipt, verdict, free, work) = run(&rotated);
        assert_eq!(
            (receipt.outcome, free, work),
            (Outcome::Reverted(0), FREE, 0)
        );
        assert!(verdict.is_none());
    }

    fn read_claim(
        case: &Case,
        input: &BlockInput,
        wire: &[u8],
    ) -> Result<(filing::Claim, nacre_ledger::MinedSibling)> {
        let compact = CompactFiling::decode_exact(wire).unwrap();
        let target =
            filing::compact_target(&case.node.env, &case.order, &case.parent, None, compact)?;
        let path = ListProof::decode_exact(compact.path).unwrap();
        filing::Claim::read_compact(
            &case.node.env,
            &case.order,
            &case.parent,
            input,
            target,
            &path,
            &mut Source,
            capacity::MemoryAllowance::new(Some(u128::MAX)),
        )
    }

    /// A compact claim on a stored guard row
    /// checks the committed histories and verdict (05 "Committed item
    /// results") before it is returned, as the v6 paths and migration replay
    /// do. A legal final stop committed with the other verdict is invalid
    /// evidence (08 §6.5 steps 2-3), never a payable mismatch.
    #[test]
    fn compact_guard_row_checks_history_and_verdict() {
        const STOP: &[u32] = &[nacre_text::END_OF_TEXT];
        let _work = crate::work::test_work();
        let dir = Temp::new();
        let case = fixture(&dir, None, 0);
        let position = 1512;
        assert_eq!(case.draw.items()[position].row.kind, 17);
        let base = case.parent.trial_exams[&case.trial.start].active();
        let job = scoring::Job::load_from(&case.draw, position, &mut Source, |kind, i, source| {
            base.load_problem(kind, i, source)
        })
        .unwrap();
        let vocabulary = case.model.config().v;
        let passes = [0, nacre_scorer::F]
            .map(|value| job.validate_guard_history(STOP, vocabulary, value, None).is_ok());
        let (consistent, inconsistent) = match passes {
            [true, false] => (0, nacre_scorer::F),
            [false, true] => (nacre_scorer::F, 0),
            other => panic!("a legal final stop has one verdict: {other:?}"),
        };
        let sibling = |values| case.sibling(1, position as u64, false, Change::Guard(STOP, values));
        let (input, wire, _) = sibling([consistent; 2]);
        assert!(read_claim(&case, &input, &wire).is_ok());
        for values in [[inconsistent, consistent], [consistent, inconsistent]] {
            let (input, wire, _) = sibling(values);
            let claim = read_claim(&case, &input, &wire).map(|_| ());
            assert!(
                matches!(claim, Err(Failure::Invalid("generated guard verdict"))),
                "{values:?}: {claim:?}"
            );
        }
        let (input, wire, _) = sibling([inconsistent, consistent]);
        let (receipt, verdict, free, work) = case
            .execute(
                &case.parent,
                &input,
                &wire,
                400_000,
                u128::MAX,
                Some(u128::MAX),
            )
            .unwrap();
        assert_eq!((receipt.outcome, free, work), (Outcome::Reverted(0), FREE, 0));
        assert!(verdict.is_none());
    }

    /// A generated compact claim authenticates
    /// both endpoints before either job runs (08 §6.5 step 2). A
    /// missing endpoint on either side waits without scoring, and the
    /// allowance holds both residents beside the larger session.
    #[test]
    fn generated_claim_loads_both_endpoints_first() {
        use replay::callback_tests::ReadFailure;
        let _work = crate::work::test_work();
        let dir = Temp::new();
        let mut case = fixture(&dir, None, 7);
        let tokenizer = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap();
        case.node.env.tokenizer = Some(Arc::new(nacre_text::Tokenizer::load(tokenizer).unwrap()));
        let (input, wire, _) = case.sibling(1, 1544, true, Change::None);
        let run = |memory| {
            case.execute(&case.parent, &input, &wire, 400_000, u128::MAX, memory)
        };
        let runs = || filing::GENERATED_RUNS.get();
        for stage in ["filing baseline endpoint", "filing child endpoint"] {
            let before = runs();
            ReadFailure::Missing.check(stage, || run(Some(u128::MAX)));
            assert_eq!(runs(), before, "{stage}: a job ran before both endpoints loaded");
        }

        let [(resident, session), (other, other_session)] = [&case.model, &case.after]
            .map(|model| scoring::endpoint_memory(model, true).unwrap());
        // The former bound held the larger endpoint and its session only.
        // One byte under both residents and the larger session leaves that
        // bound and this filing's proof, histories and job scratch room.
        let single = (resident + session).max(other + other_session);
        let both = resident + other + session.max(other_session);
        assert_eq!(both - single, resident.min(other));
        let before = runs();
        assert!(matches!(
            run(Some(both - 1)),
            Err(Failure::CapacityPending(_))
        ));
        assert_eq!(runs(), before);
        let (receipt, verdict, _, _) = run(Some(u128::MAX)).unwrap();
        assert_eq!(receipt.outcome, Outcome::Success);
        assert!(verdict.unwrap().upheld);
        assert_eq!(runs(), before + 2);
    }
}
