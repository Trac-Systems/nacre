use super::*;

#[test]
fn pinned_reads_agree_on_head_height_and_full_point() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = node.read(Select::Head).unwrap();
    let zero = genesis.at();
    assert_eq!(zero.height, 0);
    assert_eq!(zero.block_id, genesis.genesis().hash());
    assert!(genesis.header().is_none());
    assert!(matches!(genesis.inputs(), Err(Failure::NotFound)));
    assert!(genesis.trial_starts().is_empty());

    let raw = ordinary(&node, zero.block_id, 1, &[]).unwrap();
    let staged = node.stage(raw.clone()).unwrap();
    let at = At {
        height: 1,
        block_id: staged,
        ..zero
    };
    assert_eq!(node.read(Select::Head).unwrap().at(), zero);
    assert!(matches!(
        node.read(Select::At(at)),
        Err(Failure::WrongBranch)
    ));
    node.follow([]).unwrap();

    for select in [Select::Head, Select::Height(1), Select::At(at)] {
        let pin = node.read(select).unwrap();
        assert_eq!(pin.at(), at);
        assert_eq!(pin.ancestor(0).unwrap(), zero);
        assert_eq!(pin.ancestor(1).unwrap(), at);
        assert!(matches!(pin.ancestor(2), Err(Failure::NotFound)));
        assert_eq!(pin.release(), node.tip().release);
        assert_eq!(pin.ledger().height(), 1);
        assert_eq!(
            pin.ledger().state().hash(),
            node.tip().ledger.state().hash()
        );
        assert!(pin.receipts().is_empty());
        assert_eq!(pin.header().unwrap().id(), staged);
        assert_eq!(pin.inputs().unwrap().header, raw.header);
        assert_eq!(pin.inputs().unwrap().body, raw.body);
        assert_eq!(pin.trial_starts().collect::<Vec<_>>(), vec![1]);
        assert_eq!(pin.trial(1).unwrap().anchor, zero.block_id);
    }

    assert!(matches!(
        node.read(Select::Height(2)),
        Err(Failure::NotFound)
    ));
    for changed in [
        At {
            network: at.network + 1,
            ..at
        },
        At {
            fork: at.fork + 1,
            ..at
        },
        At { height: 0, ..at },
        At {
            block_id: [8; 32],
            ..at
        },
    ] {
        assert!(matches!(
            node.read(Select::At(changed)),
            Err(Failure::WrongBranch)
        ));
    }
}

#[test]
fn snapshot_survives_appends_and_expires_on_replacement() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let common = advance(&mut node, genesis, 1, 1);
    node.follow([]).unwrap();
    let common_snapshot = node.read(Select::Head).unwrap().snapshot();
    let old = advance(&mut node, common, 2, 1);
    node.follow([]).unwrap();
    let pin = node.read(Select::Head).unwrap();
    let snapshot = pin.snapshot();
    let at = pin.at();
    let at_common = pin.ancestor(1).unwrap();

    let old_suffix = advance(&mut node, old, 3, 1);
    node.follow([]).unwrap();
    let resumed = node.read_on(snapshot, Select::Head).unwrap();
    assert_eq!(resumed.at(), at);
    assert_eq!(resumed.snapshot(), snapshot);
    assert_eq!(resumed.ancestor(1).unwrap(), at_common);
    assert!(matches!(resumed.ancestor(3), Err(Failure::NotFound)));
    assert_eq!(node.read(Select::Head).unwrap().at().block_id, old_suffix);

    let replacement = advance(&mut node, common, 4, 2);
    node.follow([]).unwrap();
    let fresh = node.read(Select::Head).unwrap();
    assert_eq!(fresh.at().block_id, replacement);
    assert_eq!(fresh.ancestor(1).unwrap(), at_common);
    assert!(matches!(
        node.read_on(common_snapshot, Select::Head),
        Err(Failure::WrongBranch)
    ));
    assert!(matches!(
        node.read_on(snapshot, Select::At(at_common)),
        Err(Failure::WrongBranch)
    ));

    advance(&mut node, old_suffix, 5, 1);
    node.follow([]).unwrap();
    assert_eq!(node.read(Select::Height(2)).unwrap().at(), at);
    assert!(matches!(
        node.read_on(snapshot, Select::Head),
        Err(Failure::WrongBranch)
    ));
}

#[test]
fn paid_blocks_follow_the_selected_branch_and_a_restart() {
    /// The running count at every height against the block pay on the way.
    fn check(node: &Node, accounts: &[Hash]) {
        let head = node.read(Select::Head).unwrap().at().height;
        for height in 0..=head {
            let pin = node.read(Select::Height(height)).unwrap();
            for &account in accounts {
                let events = (1..=height)
                    .flat_map(|height| pin.wallet_events(height).unwrap().1)
                    .filter(|event| {
                        event.kind == nacre_ledger::WalletKind::BlockPay && event.account == account
                    })
                    .count();
                assert_eq!(pin.paid_blocks(account).unwrap(), events as u64, "{height}");
            }
        }
    }

    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let common = advance(&mut node, genesis, 2, 1);
    let old = advance(&mut node, common, 4, 1);
    node.follow([]).unwrap();
    let account = |height| {
        let pin = node.read(Select::Height(height)).unwrap();
        pin.header().unwrap().producer
    };
    let ours = account(1);
    assert_eq!(account(4), ours);
    let head = |node: &Node, account| {
        node.read(Select::Head)
            .unwrap()
            .paid_blocks(account)
            .unwrap()
    };
    assert_eq!(head(&node, ours), 4);
    let snapshot = node.read(Select::Head).unwrap().snapshot();

    // A later block of someone else leaves the count, also on the old snapshot.
    let tip = advance(&mut node, old, 5, 2);
    node.follow([]).unwrap();
    let theirs = node.read(Select::Head).unwrap().header().unwrap().producer;
    assert_ne!(ours, theirs);
    assert_eq!((head(&node, ours), head(&node, theirs)), (4, 1));
    let earlier = node.read_on(snapshot, Select::Head).unwrap();
    assert_eq!(earlier.paid_blocks(theirs).unwrap(), 0);
    let unpaid = [0xa5; 32];
    check(&node, &[ours, theirs, unpaid]);

    // The longer branch undoes heights 3 to 5.
    let winner = advance(&mut node, common, 6, 2);
    assert_eq!(head(&node, ours), 4, "a staged branch does not count");
    assert_eq!(node.follow([]).unwrap().common_height, 2);
    assert_eq!(parent_id(&node), winner);
    assert_eq!((head(&node, ours), head(&node, theirs)), (2, 4));
    check(&node, &[ours, theirs, unpaid]);
    drop(node);

    let mut node = dir.current_node();
    assert_eq!((head(&node, ours), head(&node, theirs)), (2, 4));
    check(&node, &[ours, theirs, unpaid]);

    // The first branch wins again.
    let back = advance(&mut node, tip, 7, 1);
    node.follow([]).unwrap();
    assert_eq!(parent_id(&node), back);
    assert_eq!((head(&node, ours), head(&node, theirs)), (6, 1));
    check(&node, &[ours, theirs, unpaid]);
}

#[test]
fn live_trials_use_the_pinned_height_and_checked_anchors() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let end = advance(&mut node, genesis, 19, 1);
    node.follow([]).unwrap();
    let head = node.read(Select::Head).unwrap();
    assert_eq!(head.at().block_id, end);
    let retained = head.trial_starts().collect::<Vec<_>>();
    assert_eq!(retained, (3..=19).collect::<Vec<_>>());
    assert!(matches!(head.trial(2), Err(Failure::NotFound)));
    assert!(matches!(head.trial(20), Err(Failure::NotFound)));
    for start in retained {
        let trial = head.trial(start).unwrap();
        assert_eq!(trial.anchor, head.ancestor(start - 1).unwrap().block_id);
        assert_eq!(trial.heights.a, start);
        assert_eq!(trial.heights.b, start + 17);
    }

    let historical = node.read(Select::Height(17)).unwrap();
    assert_eq!(
        historical.trial_starts().collect::<Vec<_>>(),
        (1..=17).collect::<Vec<_>>()
    );
    let first = historical.trial(1).unwrap();
    assert_eq!(first.anchor, genesis);
    assert_eq!(first.heights.b, 18);
}

#[test]
fn rev_c17_start_wire_on_pins() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let at_zero = node.read(Select::Head).unwrap();
    assert_eq!(at_zero.at().height, 0);
    assert_eq!(at_zero.ancestor_release(0).unwrap().block_id, genesis);
    let upcoming = at_zero.training_wire(1).unwrap();
    assert!(matches!(at_zero.training_wire(2), Err(Failure::NotFound)));
    advance(&mut node, genesis, 19, 1);
    node.follow([]).unwrap();
    for height in [1, 2, 18, 19] {
        let pin = node.read(Select::Height(height)).unwrap();
        let start = pin.training_wire(1).unwrap();
        assert_eq!(start.attempt, upcoming.attempt);
        assert_eq!(start.edit, upcoming.edit);
        assert_eq!(start.authority, upcoming.authority);
        assert_eq!(start.commitment_bytes, upcoming.commitment_bytes);
        assert_eq!(start.attempt.anchor, genesis);
        assert_eq!(start.attempt.start, 1);
        assert_eq!(start.attempt.trial, 0);
        assert_eq!(pin.ancestor_release(0).unwrap().block_id, genesis);
        assert_eq!(
            start.commitment_bytes,
            pin.parameters().value(6, "CommitBytes").unwrap()
        );
    }
}

#[test]
fn status_reads_the_frozen_publication_after_finality_conflict() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let selected = advance(&mut node, genesis, 25, 1);
    node.follow([]).unwrap();

    let status = node.read_status().unwrap();
    let before = status.at();
    let finalized = status.finalized().unwrap();
    let work = status.chainwork();
    assert_eq!(before.block_id, selected);
    assert_eq!(finalized.height, 1);

    let candidate = advance(&mut node, genesis, 26, 2);
    assert_eq!(node.read_status().unwrap().at(), before);
    assert!(matches!(
        node.follow([]),
        Err(Failure::Conflict(Conflict::SuperiorHistory { candidate: id, .. })) if id == candidate
    ));
    assert!(matches!(node.read(Select::Head), Err(Failure::Conflict(_))));
    assert!(matches!(node.follow([]), Err(Failure::Conflict(_))));
    let status = node.read_status().unwrap();
    assert_eq!(status.at(), before);
    assert_eq!(status.finalized().unwrap(), finalized);
    assert_eq!(status.chainwork(), work);
    drop(node);

    let node = dir.current_node();
    assert!(node.conflict().is_some());
    let status = node.read_status().unwrap();
    assert_eq!(status.at(), before);
    assert_eq!(status.finalized().unwrap(), finalized);
    assert_eq!(status.chainwork(), work);
}

#[test]
fn candidate_fork_lookup_is_lazy_and_logarithmic() {
    use crate::{Rejection, split::FORK_COMPARISONS};

    let _work = crate::work::test_work();
    let dir = Temp::new();
    let node = dir.current_node();
    let payout = [1; 32];
    let pin = node.read(Select::Head).unwrap();
    let block = payment(&node, pin.at().block_id, payout, &[]).unwrap();
    let header = BlockHeader::decode_exact(&block.header).unwrap();
    let replay = CandidateObservation::from_versioned_replay(
        &pin,
        None,
        &crate::HeaderEnvelope::new(crate::BlockVersion::Prepared, header.clone()),
        pin.ledger().ledger(),
        pin.entry.state.rules.terms.mining,
        (0, 0),
        None,
    );
    let order = pin.order.clone();
    for (count, training_work) in [
        (0_u32, 0),
        (1, 2),
        (2, 3),
        (15, 5),
        (16, 6),
        (17, 6),
        (127, 8),
        (128, 9),
        (129, 9),
    ] {
        let splits = (0..count)
            .map(|offset| {
                let mut digest = [0; 32];
                digest[..4].copy_from_slice(&(offset + 1).to_le_bytes());
                Rejection {
                    activation: 3 + u64::from(offset) * 2,
                    parent: [0; 32],
                    proposal: [0; 32],
                    artifact: None,
                    digest,
                }
            })
            .collect::<Vec<_>>();
        let mut current = order.clone();
        current.splits = splits.clone().into();
        let mut pin = node.read(Select::Head).unwrap();
        pin.order = &current;
        FORK_COMPARISONS.set(0);
        assert_eq!(pin.prospective_training_work(1), training_work);
        assert_eq!(
            FORK_COMPARISONS.get(),
            0,
            "training estimate, {count} choices"
        );
        pin.mining_summary(payout, None).unwrap();
        assert_eq!(FORK_COMPARISONS.get(), 0, "absent, {count} choices");
        for activity in [MiningActivity::Stopped, MiningActivity::Idle] {
            FORK_COMPARISONS.set(0);
            let inactive = MiningObservation {
                payout,
                configured: None,
                activity,
            };
            pin.mining_summary(payout, Some(&inactive)).unwrap();
            assert_eq!(FORK_COMPARISONS.get(), 0, "inactive, {count} choices");
        }
        FORK_COMPARISONS.set(0);
        let observation = MiningObservation {
            payout,
            configured: None,
            activity: MiningActivity::Candidate {
                header: &header,
                replay: &replay,
            },
        };
        let summary = pin.mining_summary(payout, Some(&observation)).unwrap();
        assert_eq!(summary.candidate.mode, Some(MiningMode::Rowless));
        let comparisons = FORK_COMPARISONS.get();
        let bound = (u32::BITS - count.leading_zeros()) as usize
            + usize::from(!count.is_power_of_two() && count != 0);
        assert!(
            comparisons <= bound,
            "{count} choices, {comparisons} comparisons"
        );
        assert_eq!(comparisons == 0, count == 0);

        for height in 0..=u64::from(count) * 2 + 4 {
            let old = splits
                .iter()
                .rev()
                .find(|split| split.activation <= height)
                .map_or(0, |split| {
                    u32::from_le_bytes(split.digest[..4].try_into().unwrap())
                });
            assert_eq!(
                current.fork_at(height),
                old,
                "{count} choices at height {height}"
            );
        }
    }
}

#[test]
fn part_read_quota_precedes_journal_loading() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let parent = parent_id(&node);
    let id = advance(&mut node, parent, 1, 1);
    node.follow([]).unwrap();

    let record = node.inputs.record(&id).unwrap();
    let pin = node.read(Select::Head).unwrap();
    let scratch = pin.package_part_scratch_bytes(0).unwrap();
    let mut content = Vec::new();
    let (mut read, mut hash) = (u64::MAX, u128::MAX);
    pin.write_package_part(0, &mut content, &mut read, &mut hash, scratch)
        .unwrap();
    assert!(u64::MAX - read >= record.bytes);
    assert!(u128::MAX - hash >= 2 * u128::from(record.bytes));

    // An attempted load would encounter this missing record.
    let path = node
        .archive
        .directory()
        .join(format!("{:020}.nbe", record.number));
    std::fs::remove_file(path).unwrap();
    content.clear();
    (read, hash) = (0, 0);
    assert!(matches!(
        pin.write_package_part(0, &mut content, &mut read, &mut hash, scratch),
        Err(Failure::StagingCapacity("package part read bytes"))
    ));
    assert!(content.is_empty());
    assert_eq!((read, hash), (0, 0));
    read = u64::MAX;
    assert!(matches!(
        pin.write_package_part(0, &mut content, &mut read, &mut hash, scratch),
        Err(Failure::StagingCapacity("package part hash bytes"))
    ));
    assert_eq!((read, hash), (u64::MAX, 0));
}

#[test]
fn historical_parent_has_no_mining_template() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let origin = parent_id(&node);
    let parent = advance(&mut node, origin, 1, 1);
    node.follow([]).unwrap();
    let payout = [1; 32];
    let input = payment(&node, parent, payout, &[]).unwrap();
    let header = BlockHeader::decode_exact(&input.header).unwrap();
    let pin = node.read(Select::Head).unwrap();
    let ledger = pin.ledger().ledger().clone();
    let mining = pin.entry.state.rules.terms.mining;
    let replay = CandidateObservation::from_versioned_replay(
        &pin,
        None,
        &crate::HeaderEnvelope::new(crate::BlockVersion::Prepared, header.clone()),
        &ledger,
        mining,
        (0, 0),
        None,
    );
    let observation = MiningObservation {
        payout,
        configured: None,
        activity: MiningActivity::Candidate {
            header: &header,
            replay: &replay,
        },
    };
    let before = node
        .mining_status(payout, Some(&observation), Some(parent))
        .unwrap();
    assert_eq!(before.candidate.mode, Some(MiningMode::Rowless));
    advance(&mut node, parent, 2, 1);
    node.follow([]).unwrap();
    let stale = node
        .mining_status(payout, Some(&observation), Some(parent))
        .unwrap();
    assert_eq!(stale.candidate.mode, Some(MiningMode::Idle));
    assert_eq!(stale.candidate.template, None);
}

#[cfg(unix)]
#[test]
fn budget_status_propagates_journal_permission_errors() {
    use std::{fs, io::ErrorKind, os::unix::fs::PermissionsExt};

    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let parent = parent_id(&node);
    let id = advance(&mut node, parent, 1, 1);
    node.follow([]).unwrap();

    let record = node.inputs.record(&id).unwrap();
    let path = dir
        .0
        .join("chain")
        .join(format!("{:020}.nbe", record.number));
    let permissions = fs::metadata(&path).unwrap().permissions();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    let denied = fs::File::open(&path).is_err_and(|e| e.kind() == ErrorKind::PermissionDenied);
    let report = node.budget_status(None);
    fs::set_permissions(&path, permissions).unwrap();
    if denied {
        assert!(matches!(report, Err(Failure::Io(e)) if e.kind() == ErrorKind::PermissionDenied));
    }
    fs::remove_file(path).unwrap();
    assert_eq!(
        node.budget_status(None).unwrap().available_package_parts,
        Some(0)
    );
}

#[test]
fn live_export_checks_configured_mounts() {
    struct Mounts;

    impl capacity::Source for Mounts {
        fn disk(&self, _: &std::path::Path) -> Option<u128> {
            Some(u128::MAX)
        }

        fn memory(&self) -> Option<u128> {
            Some(u128::MAX)
        }

        fn filesystem(&self, path: &std::path::Path) -> Option<capacity::FilesystemCapacity> {
            let mount = if path.ends_with(".nacre-export-staging/folders") {
                "staging"
            } else {
                "destination"
            };
            let mut filesystem = capacity::Host.filesystem(path)?;
            filesystem.mount = mount.into();
            filesystem.available.bytes = Some(u128::MAX);
            filesystem.available.files = Some(u128::MAX);
            Some(filesystem)
        }
    }

    let _work = crate::work::test_work();
    let dir = Temp::new();
    let out = Temp::new();
    std::fs::create_dir_all(out.0.join(".nacre-export-staging/folders")).unwrap();
    let mut node = dir.current_node();
    node.env.capacity_source = Arc::new(Mounts);
    let model = node.model().unwrap();
    let result = node.preflight_export(
        model.manifest(),
        &out.0.join("export"),
        None,
        capacity::ExportDemand {
            bytes: 1,
            files: 1,
            memory: 1,
        },
    );
    assert!(matches!(
        result,
        Err(Failure::Invalid("export staging filesystem"))
    ));
}

fn cold_migration_capacity(won: bool, legacy: bool) -> (capacity::Report, Manifest, Manifest) {
    use nacre_rules::{Transition, TransitionOutcome};

    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let mut node = dir.current_node();
    let parent = parent_id(&node);
    let prior = bundle.zero_model;
    let mut config = prior.config().clone();
    config.layers.push(config.initial_layer(config.n));
    config.n += 1;
    let elements = prior.tensors()[0].geometry().chunk_elements(0).unwrap();
    let mut field = vec![0; elements * 4];
    field[..4].copy_from_slice(&1f32.to_le_bytes());
    let chunk = nacre_store::Chunk::new(field).unwrap();
    let digest = chunk.digest();
    let candidate = Manifest::build(config, |tensor, geometry, ordinal| {
        if tensor.name == prior.tensors()[0].name() && ordinal == 0 {
            Ok(digest)
        } else {
            nacre_store::zero_hash(geometry.chunk_elements(ordinal)?)
        }
    })
    .unwrap();
    node.stage_upgrade_object(17, candidate.model_hash(), &candidate.encode().unwrap())
        .unwrap();
    node.stage_upgrade_object(16, digest, &chunk.encode().unwrap())
        .unwrap();
    node.env.store.put_chunk(digest, elements, &chunk).unwrap();
    node.env.store.put_manifest(&candidate).unwrap();
    if !won {
        archive::remove_journal_fixture(&node.env.store.manifest_path(candidate.model_hash()));
    }
    let mut input = ordinary(&node, parent, 1, &[]).unwrap();
    let mut header = BlockHeader::decode_exact(&input.header).unwrap();
    header.item_count = nacre_exam::DRAW_ROWS as u64;
    let transition = Transition {
        proposal: [1; 32],
        artifact: Some([2; 32]),
        outcome: if won {
            TransitionOutcome::Active
        } else {
            TransitionOutcome::Failed
        },
        rules: header.rules,
        model: if won {
            candidate.model_hash()
        } else {
            prior.model_hash()
        },
        minimum: u128::from(header.last_target),
    };
    header.model = transition.model;
    // The capacity scanner uses the authenticated prefix and checked endpoints.
    input.body = vec![6, 0, 0, 0];
    Some(transition.hash()).encode(&mut input.body);
    input.body.push(0);
    header.body_id = h(HashContext::BlockBody, &input.body);
    header.package_bytes = input.body.len() as u64;
    input.header = header.encode_to_vec();
    let source = fixed_capacity(u128::MAX);
    let id = header.id();
    let summary = archive::RegistrationSummary::checked(header.height, id, &[]);
    let record = node
        .archive
        .block(
            &input,
            None,
            summary,
            &[prior.model_hash(), candidate.model_hash()],
            source.as_ref(),
            || Ok(()),
        )
        .unwrap();
    node.archive.head(id, (0, parent), source.as_ref()).unwrap();
    drop(node);
    if legacy {
        super::spill::use_legacy_identity(&dir, false);
        let chain = dir.0.join("chain");
        let block = chain.join(format!("{:020}.nbe", record.number));
        let mut raw = std::fs::read(&block).unwrap();
        raw.truncate(raw.len() - size_of::<Hash>());
        assert_eq!(raw.pop(), Some(0)); // Empty proof follows the model list.
        raw.truncate(raw.len() - (2 * size_of::<Hash>() + 1));
        raw.push(0);
        archive::write_journal_fixture(&block, &raw);
        let head = chain.join(format!("{:020}.nbe", record.number + 1));
        archive::write_journal_fixture(&head, &Archive::head_bytes(id, (0, parent)));
    }
    let report =
        capacity::preflight_local(&dir.0, &bundle.genesis, &table, source.as_ref()).unwrap();
    (report, prior, candidate)
}

#[test]
fn cold_capacity_recovers_losing_migration_endpoint() {
    let (report, prior, candidate) = cold_migration_capacity(false, false);
    let model = report.categories[&capacity::Category::CanonicalModel];
    assert_eq!(model.logical, prior.stats().parameters * 4);
    assert_eq!(model.additional_disk, candidate.stats().encoded_bytes);
}

#[test]
fn cold_capacity_recovers_legacy_losing_migration_endpoint() {
    use nacre_rules::{Transition, TransitionOutcome};

    let _work = crate::work::test_work();
    let _funds = fixture_funds(50_000_000_000);
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let mut node = dir.current_node();
    let origin = parent_id(&node);
    let funded = advance(&mut node, origin, 1, 1);
    let tokenizer = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer"),
        PathBuf::from,
    );
    upgrades::stage_predecessor(&node, &bundle, &dir.0, &tokenizer);
    let (proposal, _) = upgrades::migration_proposal(&node, &bundle, "legacy loss", 0);
    let _lock = ColdFixtureLock::hold(proposal.hash());
    let action = upgrades::proposal_action(&proposal);
    let posted = ordinary(&node, funded, 1, &[signed_at(net(), 2, 0, &action)]).unwrap();
    let posted = node.stage(posted).unwrap();
    let parent = advance(&mut node, posted, 3, 1);
    let checked = &node.nodes[&parent].state;
    let live = checked.upgrades.due(4).unwrap();
    let candidate = live.capacity_candidate().unwrap().clone();
    let prior = &bundle.zero_model;
    assert_eq!(
        checked
            .ledger
            .ledger()
            .proposal(live.row.id)
            .unwrap()
            .unwrap()
            .principal,
        0
    );
    for (&digest, &elements) in candidate.fields() {
        if digest != nacre_store::zero_hash(elements).unwrap() {
            let mut field = vec![0; elements * 4];
            field[..4].copy_from_slice(&1f32.to_le_bytes());
            let chunk = nacre_store::Chunk::new(field).unwrap();
            node.env.store.put_chunk(digest, elements, &chunk).unwrap();
        }
    }
    std::fs::remove_file(node.env.store.manifest_path(candidate.model_hash())).unwrap();
    let transition = Transition {
        proposal: proposal.hash(),
        artifact: proposal.artifact,
        outcome: TransitionOutcome::Failed,
        rules: bundle.genesis.rules,
        model: prior.model_hash(),
        minimum: checked.ledger.state().minimum,
    };
    let mut input =
        payment_with_failed_transition(&node, parent, [1; 32], &[], Some(transition.clone()))
            .unwrap();
    let mut header = BlockHeader::decode_exact(&input.header).unwrap();
    header.item_count = nacre_exam::DRAW_ROWS as u64;
    input.header = header.encode_to_vec();
    let id = header.id();
    let source = fixed_capacity(u128::MAX);
    let record = node
        .archive
        .block(
            &input,
            None,
            archive::RegistrationSummary::checked(header.height, id, &[]),
            &[prior.model_hash(), candidate.model_hash()],
            source.as_ref(),
            || Ok(()),
        )
        .unwrap();
    node.archive.head(id, (0, origin), source.as_ref()).unwrap();
    drop(node);

    super::spill::use_legacy_identity(&dir, false);
    let chain = dir.0.join("chain");
    for number in 1..=record.number {
        let block = chain.join(format!("{number:020}.nbe"));
        let mut raw = std::fs::read(&block).unwrap();
        raw.truncate(raw.len() - size_of::<Hash>());
        assert_eq!(raw.pop(), Some(0));
        let models = if number == record.number { 2 } else { 0 };
        raw.truncate(raw.len() - models * size_of::<Hash>());
        assert_eq!(raw.pop(), Some(models as u8));
        raw.push(0);
        archive::write_journal_fixture(&block, &raw);
    }
    let head = chain.join(format!("{:020}.nbe", record.number + 1));
    archive::write_journal_fixture(&head, &Archive::head_bytes(id, (0, origin)));
    let before = archive_sizes(&dir.0);
    let report = capacity::preflight_bootstrap(
        &dir.0,
        &bundle.genesis,
        &table,
        source.as_ref(),
        false,
        None,
    )
    .unwrap();
    let model = report.categories[&capacity::Category::CanonicalModel];
    assert_eq!(model.logical, prior.stats().parameters * 4);
    assert_eq!(model.additional_disk, candidate.stats().encoded_bytes);
    assert_eq!(archive_sizes(&dir.0), before);
}

thread_local! {
    static COLD_FIXTURE_PROPOSAL: std::cell::Cell<Option<(Hash, u64)>> = const { std::cell::Cell::new(None) };
}

pub(in crate::node) struct ColdFixtureLock;

impl ColdFixtureLock {
    fn hold(proposal: Hash) -> Self {
        Self::hold_at(proposal, 2)
    }

    /// Lock `proposal` at `at + 1` and activate it at `at + 2`, from the
    /// block at height `at` on.
    pub(in crate::node) fn hold_at(proposal: Hash, at: u64) -> Self {
        assert!(
            COLD_FIXTURE_PROPOSAL
                .replace(Some((proposal, at)))
                .is_none()
        );
        Self
    }
}

impl Drop for ColdFixtureLock {
    fn drop(&mut self) {
        COLD_FIXTURE_PROPOSAL.set(None);
    }
}

/// Accelerate the lock in this fixture. The block still commits to the
/// checked proposal and schedules the principal refund through settlement.
pub(in crate::node) fn cold_migration_fixture_lock(
    height: u64,
    book: &mut upgrade::Book,
) -> Option<nacre_ledger::ProposalClose> {
    let (proposal, at) = COLD_FIXTURE_PROPOSAL
        .get()
        .filter(|&(_, at)| height == at)?;
    let row = &mut book
        .live
        .values_mut()
        .find(|live| live.row.id == proposal)?
        .row;
    row.status = nacre_rules::ProposalStatus::LockedIn;
    row.refunded = true;
    row.lock = Some(at + 1);
    row.activation = Some(at + 2);
    Some(nacre_ledger::ProposalClose::Schedule {
        id: proposal,
        refund: true,
    })
}

#[test]
fn cold_capacity_measures_last_published_model() {
    for legacy in [false, true] {
        let (report, _, candidate) = cold_migration_capacity(true, legacy);
        let model = report.categories[&capacity::Category::CanonicalModel];
        assert_eq!(model.logical, candidate.stats().parameters * 4);
    }
}
