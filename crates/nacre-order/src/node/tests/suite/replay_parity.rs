mod replay_parity {
    //! Mined block exchange with the independent Python reader and producer.
    use super::super::*;
    use crate::{BlockVersion, ComparisonShape, HeaderEnvelope};
    use nacre_codec::{Hasher, ListProof, VarU64};
    use nacre_exam::{CatalogPins, Policy1};
    use nacre_rules::outcome::{OutcomeDraw, Registry};
    use super::super::exchange::{bytes, hex, input, run_script};
    use serde_json::{Value, json};
    use std::ffi::OsStr;

    fn run_python(mode: &str, exchange: &Path) -> String {
        run_script(
            "cross_node_blocks.py",
            &[OsStr::new(mode), exchange.as_os_str()],
        )
    }

    fn open(dir: &Temp, mode: Check) -> Node {
        let table = ParameterTable::private_tiny();
        Coordinator::fixture_with_access(
            &dir.0,
            &tiny_genesis::genesis(&table).genesis,
            &table,
            Source,
            vec![],
            ArchiveAccess::Write(mode),
        )
        .unwrap()
    }

    fn projection(pin: &ReadPin<'_, Fixture>) -> Value {
        let header = pin.header().unwrap();
        let snapshot = &pin.entry.state;
        let k = snapshot.capacity.exponents();
        json!({
            "height": pin.at().height,
            "id": hex(&pin.at().block_id),
            "state": hex(&snapshot.ledger.state().encode_to_vec()),
            "model": hex(&snapshot.release.point.model),
            "rules": hex(&header.rules),
            "chainwork": pin.chainwork(),
            "gain": header.gain,
            "target": header.last_target,
            "improvements": snapshot.ledger.improvements(),
            "capacity": [k.score, k.data, k.positions, k.registration],
        })
    }

    fn check_projection(pin: &ReadPin<'_, Fixture>, expected: &Value) {
        let actual = projection(pin);
        for (field, value) in actual.as_object().unwrap() {
            let expected = if field == "state" && expected.get("checkpoint").is_some() {
                &expected["checkpoint"]
            } else {
                &expected[field]
            };
            assert_eq!(value, expected, "height {} {field}", pin.at().height);
        }
        let header = pin.header().unwrap();
        let state = nacre_rules::State::decode_exact(&bytes(&expected["state"])).unwrap();
        assert_eq!(state.hash(), header.state);
    }

    fn check_settlement(pin: &ReadPin<'_, Fixture>, row: &Value) {
        if let Some(entries) = row["settlement"].as_array() {
            for entry in entries {
                let i = entry[0].as_u64().unwrap() as usize;
                let (tx, receipt) = pin.settlement_proofs(i).unwrap();
                assert_eq!(
                    tx,
                    bytes(&entry[1]),
                    "height {} TxProof {i}",
                    pin.at().height
                );
                assert_eq!(
                    receipt,
                    bytes(&entry[2]),
                    "height {} ReceiptProof {i}",
                    pin.at().height
                );
            }
        }
        if let Some(entry) = row["ancestry"].as_array() {
            let height = entry[0].as_u64().unwrap();
            let prior = pin.ancestor(height).unwrap();
            let page = pin.ancestry_page(prior).unwrap();
            assert_eq!(
                page,
                bytes(&entry[1]),
                "height {} ancestry",
                pin.at().height
            );
            pin.verify_ancestry_page(prior, &page, pin.at().block_id)
                .unwrap();
        }
    }

    fn install(node: &mut Node, row: &Value) -> Hash {
        let header = BlockHeader::decode_exact(&bytes(&row["header"])).unwrap();
        let id = node.stage(input(row)).unwrap_or_else(|error| {
            panic!("height {} stage: {error:?}", header.height);
        });
        assert_eq!(id, header.id());
        id
    }

    fn publish(node: &mut Node, row: &Value) {
        node.follow([]).unwrap();
        let pin = node.read(Select::Head).unwrap();
        check_projection(&pin, row);
        check_settlement(&pin, row);
    }

    fn check_missing(node: &mut Node, row: &Value) {
        let before = node.read(Select::Head).unwrap().snapshot();
        let mut absent = input(row);
        let id = BlockHeader::decode_exact(&absent.header).unwrap().id();
        absent.payloads.clear();
        assert!(matches!(
            node.stage(absent),
            Err(Failure::Pending | Failure::MissingData)
        ));
        assert!(!node.staged(id));
        assert_eq!(node.read(Select::Head).unwrap().snapshot(), before);
    }

    fn score_records(
        pin: &ReadPin<'_, Fixture>,
        improvement: &body::Improvement<'_>,
    ) -> (Value, Value) {
        let panel = pin.entry.panel.as_ref().unwrap();
        let draw = improvement.draw;
        let ids = [panel.models[0].model_hash(), panel.models[1].model_hash()];
        let mut endpoints = ids.map(|id| {
            let mut prefix = 1u16.encode_to_vec();
            draw.encode(&mut prefix);
            id.encode(&mut prefix);
            VarU64(panel.items.len() as u64).encode(&mut prefix);
            let mut stream = Hasher::new(HashContext::ExamScores);
            stream.update(&prefix);
            stream
        });
        for row in &panel.items {
            endpoints[0].update(&row.baseline.encode_to_vec());
            endpoints[1].update(&row.child.encode_to_vec());
        }
        let [before, after] = endpoints.map(|stream| hex(&stream.finalize()));
        let columns = json!([{"draw": hex(&draw), "before_scores": before, "after_scores": after}]);
        let mut proofs = Vec::new();
        for i in [0, panel.items.len() as u64 - 1] {
            let mut work = u128::MAX;
            let encoded = pin
                .item_proof(i)
                .unwrap()
                .encode(&mut work, u128::MAX)
                .unwrap();
            proofs.push(json!([i, hex(&encoded)]));
        }
        (columns, json!(proofs))
    }

    #[test]
    fn mined_blocks_cross_producers_and_fresh_stores() {
        let dir = Temp::new();
        std::fs::create_dir(&dir.0).unwrap();
        let exchange = dir.0.join("exchange.json");
        run_python("produce", &exchange);
        let mut data: Value = serde_json::from_slice(&std::fs::read(&exchange).unwrap()).unwrap();
        let _funds = fixture_funds(u128::from(data["funds"].as_u64().unwrap()));
        let (sample_dir, full_dir) = (Temp::new(), Temp::new());
        let mut sample = open(&sample_dir, Check::Sample);
        let mut full = open(&full_dir, Check::All);
        for node in [&mut sample, &mut full] {
            assert_eq!(hex(&parent_id(node)), data["genesis"]);
            for row in data["prefix"].as_array().unwrap() {
                install(node, row);
                publish(node, row);
            }
        }

        let python = &data["landing"];
        let raw = input(python);
        let python_header = BlockHeader::decode_exact(&raw.header).unwrap();
        let parent = &sample.tip();
        let (_, parsed) = body::capacity_body(
            &raw.body,
            &python_header,
            &parent.rules,
            parent.capacity.exponents(),
        )
        .unwrap();
        let parsed = parsed.unwrap();
        let [edit] = parsed.edits.as_slice() else {
            panic!("one checked public opening");
        };
        let mut opening = edit.core.to_vec();
        VarU64(edit.authority.len() as u64).encode(&mut opening);
        opening.extend(edit.authority);
        let (mut produced, _, key) = sample
            .prepare_scored_block(
                sample.read(Select::Head).unwrap().snapshot(),
                [0x74; 32],
                python_header.time_ms,
                &parsed.trial,
                &[&opening],
                &raw.payloads,
            )
            .unwrap()
            .expect("Rust scored producer");
        let first_difference = produced
            .body
            .iter()
            .zip(&raw.body)
            .position(|(a, b)| a != b);
        assert!(
            first_difference.is_none() && produced.body.len() == raw.body.len(),
            "height {} body first differing byte: {:?}, Rust/Python lengths {}/{}",
            python_header.height,
            first_difference,
            produced.body.len(),
            raw.body.len()
        );
        assert_eq!(produced.payloads, raw.payloads);
        let sealed =
            crate::work::mine_for_test(BlockHeader::decode_exact(&produced.header).unwrap(), &key);
        assert_ne!(sealed.producer, python_header.producer);
        assert_eq!(sealed.item_root, python_header.item_root);
        assert_eq!(sealed.part_root, python_header.part_root);
        produced.header = sealed.encode_to_vec();

        check_missing(&mut sample, python);
        install(&mut sample, python);
        publish(&mut sample, python);
        let (columns, proofs) = score_records(&sample.read(Select::Head).unwrap(), &parsed);
        assert_eq!(columns, python["comparisons"]);
        assert_eq!(proofs, python["item_proofs"]);

        let mut rust = json!({
            "header": hex(&produced.header),
            "body": hex(&produced.body),
            "payloads": produced.payloads.iter().map(|(id, raw)| [hex(id), hex(raw)]).collect::<Vec<_>>(),
        });
        check_missing(&mut full, &rust);
        assert_eq!(full.stage(produced.clone()).unwrap(), sealed.id());
        full.follow([]).unwrap();
        {
            let pin = full.read(Select::Head).unwrap();
            let (columns, proofs) = score_records(&pin, &parsed);
            assert_eq!(columns, python["comparisons"]);
            rust["comparisons"] = columns;
            rust["item_proofs"] = proofs;
            rust["ancestry"] = json!([
                pin.at().height - 1,
                hex(&pin
                    .ancestry_page(pin.ancestor(pin.at().height - 1).unwrap())
                    .unwrap())
            ]);
            rust.as_object_mut()
                .unwrap()
                .extend(projection(&pin).as_object().unwrap().clone());
        }
        data["rust"] = rust;

        let (sample_before, full_before) = (
            sample.read(Select::Head).unwrap().snapshot(),
            full.read(Select::Head).unwrap().snapshot(),
        );
        for node in [&mut sample, &mut full] {
            for row in data["alternate"].as_array().unwrap() {
                install(node, row);
            }
            publish(node, &data["alternate"][1]);
            assert_eq!(node.tip().ledger.improvements(), 0);
        }
        let expected = sample.read(Select::Head).unwrap().snapshot();
        assert_eq!(expected, full.read(Select::Head).unwrap().snapshot());
        assert!(
            expected.revision > sample_before.revision && expected.revision > full_before.revision
        );
        drop((sample, full));
        for (dir, mode) in [(&sample_dir, Check::Sample), (&full_dir, Check::All)] {
            let reopened = open(dir, mode);
            let pin = reopened.read(Select::Head).unwrap();
            assert_eq!(pin.at(), expected.head);
            check_projection(&pin, &data["alternate"][1]);
        }
        std::fs::write(&exchange, serde_json::to_vec(&data).unwrap()).unwrap();
        assert_eq!(
            run_python("check", &exchange).trim(),
            "X2 checked both producer landings, two payload retries and two disconnects"
        );
    }

    #[test]
    fn active_funded_columns_and_causal_checks() {
        use crate::node::policy1::{
            causal::CausalReplay, columns, history::HistoryVerifier, row, stats,
        };

        let dir = Temp::new();
        std::fs::create_dir(&dir.0).unwrap();
        let exchange = dir.0.join("active.json");
        run_python("active", &exchange);
        let data: Value = serde_json::from_slice(&std::fs::read(&exchange).unwrap()).unwrap();
        let raw = input(&data);
        let rules = Rules::new(&ParameterTable::private_tiny()).unwrap();
        let envelope = HeaderEnvelope::decode_bounded(&raw.header, &rules.order).unwrap();
        let header = envelope.fields();
        assert_eq!(envelope.version(), BlockVersion::Active);
        assert_eq!(hex(&envelope.id()), data["id"]);
        assert_eq!(envelope.encode_to_vec(), raw.header);
        envelope
            .verify_work(&bytes(&data["work_key"]).try_into().unwrap())
            .unwrap();
        header.verify_body_id(&raw.body).unwrap();
        let state = nacre_rules::State::decode_exact(&bytes(&data["state"])).unwrap();
        assert_eq!(header.state, state.hash());
        assert_eq!(header.bond, tiny_genesis::FIRST_SCORE_BOND);
        let limits = rules.order.capacity().wire_limits(
            nacre_rules::capacity::Exponents {
                score: 1,
                ..Default::default()
            },
            [],
        );
        let (prefix, items, detached) = body::BodyPrefix::read(
            &raw.body,
            header,
            &rules,
            &BTreeMap::new(),
            &body::BodyBounds {
                live: limits,
                landing: Some(limits),
                max_edits: 2,
                migration: false,
            },
            envelope.version(),
        )
        .unwrap();
        let improvement = prefix.improvement.unwrap();
        assert_eq!(improvement.edits.len(), 2);
        let payloads = improvement.edits.iter().map(|edit| {
            let raw = &raw.payloads[&edit.opening.payload];
            assert_eq!(raw.len() as u64, edit.opening.length);
            assert_eq!(h(HashContext::EditPayload, raw), edit.opening.payload);
            raw
        });
        let mut package = raw.body.clone();
        package.extend(payloads.flatten());
        assert_eq!(
            raw.body.len() as u128 + detached,
            u128::from(header.package_bytes)
        );
        assert_eq!(
            nacre_codec::merkle_root_iter(package.chunks(1 << 20)),
            header.part_root
        );
        assert_eq!(
            nacre_codec::merkle_root_iter(improvement.edits.iter().map(|edit| edit.opening.commit)),
            improvement.root
        );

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
        let pool = bytes(&data["pool"]);
        let pool_key = ObjectKey::from_wire(nacre_exam::ObjectKind::Pool, &pool);
        assert_eq!(pool_key.id, header.pool);
        let mut source = |key, max| {
            if key == pool_key {
                assert!(pool.len() <= max);
                Ok(Some(pool.clone()))
            } else {
                Source.fetch(key, max)
            }
        };
        let base = Catalog::stage_fixture_with_policy(
            CatalogPins {
                pool: pool_key.id,
                suites: header.guards,
                tokenizer: tiny_genesis::genesis(&rules.table).genesis.tokenizer,
            },
            nacre_codec::Network::from_id(header.network).unwrap(),
            tiny_genesis::genesis(&rules.table).genesis.zero_model,
            &mut source,
            Some(Policy1::new(Arc::new(registry.clone()), Arc::default())),
        )
        .unwrap();
        let mut history = ExamHistory::new(base);
        let trial = &improvement.trial;
        let mut ancestry = data["draw_headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|wire| HeaderEnvelope::decode_bounded(&bytes(wire), &rules.order).unwrap());
        let mut previous = ancestry.next().unwrap();
        assert_eq!(previous.fields().height, trial.draw_height);
        assert_eq!(previous.id(), trial.draw_block);
        let draw_input = crate::DrawInput {
            network: header.network,
            fork: header.fork,
            s: trial.draw_height,
            block_id: trial.draw_block,
        };
        assert_eq!(
            trial
                .delay
                .verify(&draw_input, &rules.order)
                .unwrap()
                .hash(),
            trial.seed
        );
        for current in ancestry {
            assert_eq!(current.fields().parent, previous.id());
            assert_eq!(current.fields().height, previous.fields().height + 1);
            assert_eq!(current.fields().genesis, header.genesis);
            previous = current;
        }
        assert_eq!(previous.id(), header.parent);
        assert_eq!(previous.fields().height + 1, header.height);
        assert!(header.height > trial.draw_height + rules.order.get("K"));
        let view = history
            .record_view(
                ExamTrial {
                    anchor: trial.anchor,
                    start: trial.start,
                    trial: trial.trial,
                    draw_height: trial.draw_height,
                },
                &[],
                |_| panic!("empty View must not request an opening"),
            )
            .unwrap();
        let draw_wire = bytes(&data["draw"]);
        let advertised = OutcomeDraw::decode_exact(&draw_wire, &registry).unwrap();
        let schedule = advertised.plan.schedule(&registry).unwrap();
        let draw = view.draw_with_plan(trial.seed, &advertised.plan).unwrap();
        assert_eq!(draw.encode_to_vec(), draw_wire);
        assert_eq!(draw.hash(), improvement.draw);
        assert_eq!(draw.pool(), improvement.view);
        let jobs = scoring::DrawJobs::load(view, draw, &mut source).unwrap();
        let stored = columns::stored_selection(jobs.draw());
        let ordinals: Vec<_> = stored.iter().map(|row| row.ordinal).collect();
        assert_eq!(json!(ordinals), data["ordinals"]);
        let models: Vec<Hash> = data["models"]
            .as_array()
            .unwrap()
            .iter()
            .map(|wire| bytes(wire).try_into().unwrap())
            .collect();
        assert_eq!(models[2], header.model);
        assert_eq!(models[1], improvement.edits[0].after);
        let rows = items.remaining_bytes();
        let layout = columns::RowLayout::regular(advertised.hash(), &stored, &schedule).unwrap();
        let (commitments, measurements) = stats::scan(
            rows,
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
        .unwrap();
        assert_eq!(commitments.count, 3120);
        for (i, (column, measured)) in commitments.comparisons.iter().zip(measurements).enumerate()
        {
            let want = &data["comparisons"][i];
            assert_eq!(hex(&column.before_scores), want["before_scores"]);
            assert_eq!(hex(&column.after_scores), want["after_scores"]);
            let want = &data["statistics"][i];
            assert_eq!(json!(measured.quality), want["D"]);
            assert_eq!(json!(measured.se), want["se"]);
            assert_eq!(json!(measured.guards_pass), want["guards"]);
            assert_eq!(json!(measured.threshold), want["threshold"]);
            assert_eq!(json!(measured.endpoints), want["endpoints"]);
            assert_eq!(measured.quality, improvement.edits[i].quality);
            assert_eq!(
                improvement.edits[i].gain,
                measured.quality as u64 + improvement.edits[i].credit,
            );
        }

        let geometry = ComparisonShape::regular(BlockVersion::Active, Some(&schedule), 2).unwrap();
        let layout = row::RowLayout::new(BlockVersion::Active, Some(&schedule), &ordinals).unwrap();
        let memory = capacity::MemoryAllowance::new(Some(u128::MAX));
        let tokenizer = Tokenizer::load(Path::new(
            &std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("tokenizer fixture"),
        ))
        .unwrap();
        let verifier = HistoryVerifier::new(layout, trial.seed, Some(&tokenizer), memory).unwrap();
        let mut histories = 0;
        verifier
            .verify_panel(
                rows,
                header.item_count,
                geometry,
                jobs.jobs(),
                |_, _, counts| {
                    histories += usize::from(counts.is_some());
                },
            )
            .unwrap();
        assert_eq!(histories, 3 * 16);

        let store = Store::open(dir.0.join("rust-models")).unwrap();
        let mut endpoints = Vec::new();
        for id in &models {
            let model = Manifest::read(
                std::fs::File::open(dir.0.join(format!("models/{}.manifest", hex(id)))).unwrap(),
            )
            .unwrap();
            assert_eq!(model.model_hash(), *id);
            for (&digest, &elements) in model.fields() {
                if digest != nacre_store::zero_hash(elements).unwrap() {
                    let raw = std::fs::read(dir.0.join("models").join(hex(&digest))).unwrap();
                    assert_eq!(raw.len(), elements * 4);
                    assert_eq!(store.put_field(&raw).unwrap(), digest);
                }
            }
            assert_eq!(store.put_manifest(&model).unwrap(), *id);
            endpoints.push(scoring::Endpoint::load(&store, &model).unwrap());
        }

        let causal = CausalReplay::new(&schedule, trial.seed, Some(&tokenizer), memory);
        let sample: BTreeSet<_> = data["sample"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry.as_u64().unwrap())
            .collect();
        let expected_sample: BTreeSet<_> = (0..2)
            .flat_map(|pair| {
                (0..30)
                    .chain(940..942)
                    .chain(1000..1016)
                    .chain([1512, 1544])
                    .map(move |position| pair * 1560 + position)
            })
            .collect();
        assert_eq!(sample, expected_sample);
        let proof = bytes(&data["item_proof"]);
        let mut result_ids = Vec::new();
        let (mut sampled, mut generated) = (0, 0);
        for (i, item) in (0u64..)
            .zip(row::ItemRows::new(rows, header.item_count, geometry, Some(layout)).unwrap())
        {
            let item = item.unwrap();
            let pair = (item.comparison - 1) as usize;
            let mut input = 3u16.encode_to_vec();
            improvement.draw.encode(&mut input);
            models[pair].encode(&mut input);
            models[pair + 1].encode(&mut input);
            input.extend(item.raw);
            result_ids.push(h(HashContext::ExamResult, &input));
            let ends = [&endpoints[pair], &endpoints[pair + 1]];
            if item.kind == 25 {
                assert!(!causal.compare(&item, ends).unwrap(), "generated row {i}");
                generated += 1;
            }
            if sample.contains(&i) {
                if item.kind < 25 {
                    let job = &jobs.jobs()[item.position as usize];
                    for (side, endpoint) in ends.into_iter().enumerate() {
                        let (score, history) = job
                            .run_with_history(endpoint, item.kind, Some(&tokenizer))
                            .unwrap();
                        assert_eq!(
                            score.value, item.scores[side].value,
                            "value at row {i} side {side}"
                        );
                        assert!(
                            score
                                .checks
                                .as_slice()
                                .iter()
                                .copied()
                                .eq(item.scores[side].checks()),
                            "checks at row {i} side {side}"
                        );
                        assert!(
                            history.into_iter().eq(item.histories[side].tokens()),
                            "history at row {i} side {side}"
                        );
                    }
                }
                sampled += 1;
            }
            if i + 1 == header.item_count {
                let mut local = 3u16.encode_to_vec();
                envelope.id().encode(&mut local);
                local.extend(item.raw);
                ListProof::build(&result_ids, i).unwrap().encode(&mut local);
                assert_eq!(local, proof);
            }
        }
        assert_eq!(sampled, 100);
        assert_eq!(generated, 32);
    }

    /// The active replay gate: a policy-1 scored landing produced by the
    /// Rust producer core on the staged activation replays identically in
    /// a fresh Rust store, with missing and restored detached data, and the
    /// independent Python reference reproduces its rows, root, statistics,
    /// credited claim and item proofs.
    #[test]
    fn rust_policy_one_landing_replays_in_fresh_stores_and_python() {
        use super::active_freeze::{
            enrollment, landing, misclaimed, projection, register, with_tokenizer,
        };
        use super::transition_selection::activated_with;

        let _work = crate::work::test_work();
        let dir = Temp::new();
        let (mut node, active, recorded) = activated_with(&dir, None);
        with_tokenizer(&mut node);
        let registered = register(&node, active);
        let enrollment = enrollment(&node, active, &registered);
        let enrolled = node.stage(enrollment.clone()).unwrap();
        assert_eq!(node.nodes[&enrolled].state.windows[&6].registrations(), 1);
        let trial = node.cursors[&enrolled].trial_at(6).unwrap();
        let parent = advance(&mut node, enrolled, trial.heights.b - 1, 1);
        // Windows spools only in a private directory.
        let scratch = dir.0.join("producer");
        crate::node::archive::private_dir(&scratch).unwrap();
        let produced = landing(&node, parent, &registered, &scratch);
        let input = produced.input.clone();
        let order = node.cursors[&parent].clone();
        let envelope =
            HeaderEnvelope::decode_bounded(&input.header, &order.active().parameters).unwrap();
        assert_eq!(envelope.version(), BlockVersion::Active);
        let header = envelope.fields().clone();
        assert_eq!((header.item_count, header.bond), (1544, 0));
        assert!(header.gain >= header.last_target && header.last_target > 0);
        let before = node.nodes[&parent].state.clone();
        assert_ne!(header.model, before.release.point.model);

        // Missing detached data waits without publishing anything, and a
        // claim the measured statistics do not support is rejected by the
        // credited decision after scoring.
        let mut absent = input.clone();
        absent.payloads.clear();
        assert!(matches!(
            node.stage(absent.clone()),
            Err(Failure::Pending | Failure::MissingData)
        ));
        assert!(!node.staged(envelope.id()));
        let bad = misclaimed(&node, parent, &input);
        let misclaim = |refused: Result<Hash>| {
            assert!(
                matches!(
                    refused,
                    Err(Failure::Encoding(nacre_codec::Error::InvalidValue(
                        "quality"
                    )))
                ),
                "misclaimed quality: {refused:?}"
            );
        };
        misclaim(node.stage(bad.clone()));
        let id = node.stage(input.clone()).unwrap();
        assert_eq!(id, envelope.id());
        node.follow([]).unwrap();
        assert_eq!(node.read(Select::Head).unwrap().at().block_id, id);
        let landed = Arc::clone(&node.nodes[&id].state);
        assert_eq!(landed.ledger.improvements(), 1);
        assert_eq!(landed.release.point.model, header.model);
        assert!(!landed.windows.contains_key(&trial.heights.a));
        assert_eq!(
            landed.upgrades.outcome().recorded().map(|(_, last)| last),
            Some(trial.heights.b)
        );
        let panel = node.nodes[&id].panel.as_ref().expect("active panel");
        assert_eq!((panel.item_count(), panel.root()), (1544, header.item_root));
        let mut proofs = Vec::new();
        for index in [0, 1543] {
            let proof = panel.proof(id, index).unwrap();
            assert_eq!(&proof[..2], &[3, 0]);
            assert_eq!(panel.authenticate(&header, &proof).unwrap(), index);
            proofs.push(json!([index, hex(&proof)]));
        }
        let endpoints = panel.models.clone();
        let honest = panel.proof(id, 0).unwrap();
        // A peer's v3 dispute of a valid active row is authenticated by the
        // retained panel and not upheld. A changed row is not authenticated.
        assert!(!node.dispute([0x51; 32], &honest).unwrap());
        let mut forged = honest.clone();
        forged[60] ^= 1;
        assert!(node.dispute([0x51; 32], &forged).is_err());
        assert_eq!(node.read(Select::Head).unwrap().at().block_id, id);

        // A fresh store replays the same bytes to the same results.
        let other = Temp::new();
        let (mut fresh, fresh_active, _) = activated_with(&other, Some(&recorded));
        with_tokenizer(&mut fresh);
        assert_eq!(fresh_active, active);
        assert_eq!(projection(&fresh, active), projection(&node, active));
        assert_eq!(fresh.stage(enrollment).unwrap(), enrolled);
        assert_eq!(
            advance(&mut fresh, enrolled, trial.heights.b - 1, 1),
            parent
        );
        assert_eq!(projection(&fresh, parent), projection(&node, parent));
        assert!(matches!(
            fresh.stage(absent),
            Err(Failure::Pending | Failure::MissingData)
        ));
        misclaim(fresh.stage(bad));
        assert_eq!(fresh.stage(input.clone()).unwrap(), id);
        fresh.follow([]).unwrap();
        assert_eq!(projection(&fresh, id), projection(&node, id));
        let child = node.stage(ordinary(&node, id, 1, &[]).unwrap()).unwrap();
        assert_eq!(
            fresh.stage(ordinary(&fresh, id, 1, &[]).unwrap()).unwrap(),
            child
        );
        assert_eq!(projection(&fresh, child), projection(&node, child));

        // The independent Python reference reads the same landing.
        let exchange = dir.0.join("rust-active.json");
        let models = dir.0.join("models");
        std::fs::create_dir_all(&models).unwrap();
        let store = &node.env.store;
        let mut ids = Vec::new();
        for manifest in &endpoints {
            let id = manifest.model_hash();
            std::fs::write(
                models.join(format!("{}.manifest", hex(&id))),
                manifest.encode().unwrap(),
            )
            .unwrap();
            for (&digest, &elements) in manifest.fields() {
                if digest != nacre_store::zero_hash(elements).unwrap() {
                    let raw = store.read_field(digest, elements).unwrap();
                    std::fs::write(models.join(hex(&digest)), raw).unwrap();
                }
            }
            ids.push(hex(&id));
        }
        let pool = node
            .source
            .clone()
            .fetch(
                ObjectKey::new(nacre_exam::ObjectKind::Pool, header.pool),
                usize::MAX,
            )
            .unwrap()
            .unwrap();
        let (network, fork) = before.windows[&trial.heights.a]
            .outcome()
            .unwrap()
            .context()
            .net;
        let mut net = network.to_le_bytes().to_vec();
        net.extend(fork.to_le_bytes());
        let data = json!({
            "id": hex(&id),
            "header": hex(&input.header),
            "body": hex(&input.body),
            "payloads": input.payloads.iter().map(|(id, raw)| [hex(id), hex(raw)]).collect::<Vec<_>>(),
            "parameters": hex(&before.rules.table.encode_to_vec()),
            "pool": hex(&pool),
            "net": hex(&net),
            "plan": hex(&produced.plan),
            "models": ids,
            "minimum": before.ledger.state().minimum,
            "next_minimum": landed.ledger.state().minimum,
            "quality": produced.quality,
            "se": produced.se,
            "item_proofs": proofs,
        });
        std::fs::write(&exchange, serde_json::to_vec(&data).unwrap()).unwrap();
        let output = run_python("rust-active", &exchange);
        assert!(
            output.starts_with("X2 Python read the Rust policy-1 landing: 1544 rows"),
            "{output}"
        );
        println!("{}", output.trim_end());
    }
}
