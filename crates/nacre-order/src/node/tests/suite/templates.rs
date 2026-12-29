mod templates {
    use super::super::*;
    use crate::{BlockVersion, HEADER_PREFIX_BYTES, HeaderEnvelope, WorkDatasetKey};
    use nacre_ledger::{ScoreTemplate, score_signing_message, verify_mining_score_rows};
    use nacre_rules::grants::ScoreRows;

    fn landing_bytes(case: &str, name: &str) -> Vec<u8> {
        std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../reference/traces-node/landings")
                .join(case)
                .join(name),
        )
        .unwrap()
    }

    #[test]
    fn active_mined_work_keeps_the_exact_package_in_both_modes() {
        let rules = OrderParameters::from_table(&ParameterTable::private_tiny()).unwrap();
        for (case, expected_length, expected_rows) in
            [("zero-bond", 591, 1544), ("funded", 3997, 3120)]
        {
            let raw = landing_bytes(case, "landing.header");
            let body = landing_bytes(case, "landing.body");
            let key = landing_bytes(case, "work-key.nbe").try_into().unwrap();
            let header = HeaderEnvelope::decode_bounded(&raw, &rules).unwrap();
            assert_eq!(header.version(), BlockVersion::Active);
            assert_eq!(header.encode_to_vec(), raw);
            assert_eq!(raw.len(), expected_length);
            assert_eq!(header.fields().item_count, expected_rows);
            header.check_body_prefix(&body).unwrap();
            header.fields().verify_body_id(&body).unwrap();
            header.verify_work(&key).unwrap();
            assert_ne!(header.id(), header.fields().id());
        }
    }

    #[test]
    fn active_slot_charges_only_the_comparison_bytes() {
        use crate::node::policy1::limits::{comparison_overhead, one_unit_comparison_fits};

        // The comparison-slot framing uses the same delay fields in either
        // column. The standalone constructor keeps active genesis closed.
        let rules = Rules::new(&ParameterTable::private_tiny()).unwrap();
        for rows in [1544, 1560, 16383, 16384, 16385] {
            let count_bytes = nacre_codec::VarU64(rows).encode_to_vec().len();
            let segments = rules.order.get("Segments");
            let segment_count_bytes = nacre_codec::VarU64(segments).encode_to_vec().len();
            let framing = 184 + 2 + segment_count_bytes + 32 * segments as usize + 32 + 1 + count_bytes;
            assert_eq!(comparison_overhead(&rules, rows), (framing + 6) as u128);
            for (slot, fits) in [(1048575, true), (1048576, true), (1048577, false)] {
                assert_eq!(one_unit_comparison_fits(&rules, rows, framing + slot), fits);
            }
        }
    }

    #[test]
    fn checked_work_rejects_stale_parent_key_and_selection() {
        let dir = Temp::new();
        let node = dir.current_node();
        let pin = node.read(Select::Head).unwrap();
        let binding = pin.snapshot();
        let table = OrderParameters::from_table(&ParameterTable::private_tiny()).unwrap();
        let raw = landing_bytes("zero-bond", "landing.header");
        let fixture = HeaderEnvelope::decode_bounded(&raw, &table).unwrap();
        let mut header = fixture.fields().clone();
        header.nonce = 0;
        header.parent = binding.head.block_id;
        header.height = binding.head.height + 1;
        let key = WorkDatasetKey::for_child(header.rules, header.height, |_| Some([1; 32])).unwrap();
        let template = HeaderEnvelope::new(BlockVersion::Active, header.clone()).encode_to_vec();
        let body = landing_bytes("zero-bond", "landing.body");
        let build = |encoding: &[u8], body: &[u8], parent, work_key| {
            crate::CheckedWorkTemplate::from_preview(
                (binding, key),
                header.producer,
                header.time_ms,
                (
                    BlockInput {
                        header: encoding.to_vec(),
                        body: body.to_vec(),
                        payloads: BTreeMap::new(),
                    },
                    parent,
                    work_key,
                    TransactionOutcome::default(),
                ),
                crate::work::Scored::Improvement,
                |_, _| Ok(1_000_000),
            )
        };
        let mut rowless = header.clone();
        let empty = h(HashContext::MerkleEmpty, &[]);
        rowless.item_count = 0;
        rowless.item_root = empty;
        rowless.gain = 0;
        let rowless = HeaderEnvelope::new(BlockVersion::Active, rowless).encode_to_vec();
        let mut raw = crate::FullRowlessSearch::default();
        assert_eq!(raw.search(key, &rowless, 0, 0, std::num::NonZeroUsize::MIN), Ok(None));
        assert!(raw.search(key, &template, 0, 0, std::num::NonZeroUsize::MIN).is_err());
        let original = build(&template, &body, binding, [1; 32]).unwrap();
        assert_eq!(original.test_input().header, template);
        let mut stale = binding;
        stale.revision += 1;
        assert!(matches!(build(&template, &body, stale, [1; 32]), Err(Failure::WrongBranch)));
        assert!(matches!(build(&template, &body, binding, [2; 32]), Err(Failure::WrongBranch)));
        assert!(build(&template, &body[..body.len() - 1], binding, [1; 32]).is_err());
        let rebuilt = build(&template, &body, binding, [1; 32]).unwrap();
        assert!(original.matches(&rebuilt));
        let changed = {
            let mut changed = body;
            changed.push(0);
            let mut new_header = header.clone();
            new_header.body_id = h(HashContext::BlockBody, &changed);
            let new_header = HeaderEnvelope::new(BlockVersion::Active, new_header).encode_to_vec();
            build(&new_header, &changed, binding, [1; 32]).unwrap()
        };
        assert!(!original.matches(&changed));
    }

    #[test]
    fn active_attestation_rejects_a_changed_prefix_or_post_tx_grant() {
        let _work = crate::work::test_work();
        let dir = Temp::new();
        let mut node = fund_amount(dir.current_node(), 100_000_000);
        let origin = parent_id(&node);
        let setup = signed(
            0,
            &tiny_genesis::mining_grant_action(tiny_genesis::FIRST_SCORE_BOND),
        );
        let input = ordinary(&node, origin, 1, &[setup]).unwrap();
        let funded = node.stage(input).unwrap();
        node.follow([]).unwrap();

        let common = node.nodes[&funded].state.ledger.ledger();
        let grant = common.mining_grant(SENDER).unwrap().unwrap();
        let raw = landing_bytes("funded", "landing.header");
        let mut prefix = ScoreTemplate::decode_exact(&raw[..HEADER_PREFIX_BYTES]).unwrap();
        prefix.network = net().network_id();
        prefix.fork = net().fork_id();
        prefix.producer = SENDER;
        let rules = SettlementParameters::from_checked_table(
            &ParameterTable::active().encode_to_vec(),
        )
        .unwrap();
        let policy = rules.authority_policy();
        let rows = ScoreRows::regular(1560, 2);
        let message = score_signing_message(net(), &prefix.encode_to_vec(), &grant.id, policy, rows)
            .unwrap();
        let mut proof = grant.id.to_vec();
        proof.extend(tiny_genesis::mining_key().sign(&message).unwrap().to_nbe().unwrap());
        let check = |prefix: &ScoreTemplate, rows, post_tx: &Ledger| {
            verify_mining_score_rows(
                common, post_tx, net(), &prefix.encode_to_vec(), &proof, policy, rows,
            )
        };
        let attestation = check(&prefix, rows, common).unwrap();
        for nonce in [0u128, 1, u128::MAX] {
            let mut header = prefix.encode_to_vec();
            true.encode(&mut header);
            header.extend_from_slice(&proof);
            nonce.encode(&mut header);
            assert_eq!(attestation.block_id(nonce), h(HashContext::BlockHeader, &header));
        }
        for item_count in [prefix.item_count - 1, prefix.item_count + 1] {
            let mut changed = prefix.clone();
            changed.item_count = item_count;
            assert!(check(&changed, rows, common).is_err());
        }
        for offset in [62, 70, 446, 486, 526, 558] {
            let mut wire = prefix.encode_to_vec();
            wire[offset] ^= 1;
            let changed = ScoreTemplate::decode_exact(&wire).unwrap();
            assert!(check(&changed, rows, common).is_err());
        }

        let mut close = vec![43];
        grant.id.encode(&mut close);
        let input = ordinary(&node, funded, 1, &[signed(1, &close)]).unwrap();
        // Replay the closing transaction on the common ledger in a private
        // journal so the original funded snapshot stays available.
        let parent = &node.nodes[&funded].state;
        let order = &node.cursors[&funded];
        let closed = node.env.replay(
            &node.service_branch(order),
            parent,
            &input,
            &mut Source,
            &node.inputs,
            None,
            capacity::MemoryAllowance::new(Some(u128::MAX)),
        ).unwrap();
        assert_eq!(closed.state.receipts[0].outcome, Outcome::Success);
        assert!(check(&prefix, rows, closed.state.ledger.ledger()).is_err());
        assert!(check(&prefix, rows, common).is_ok());
    }
}
