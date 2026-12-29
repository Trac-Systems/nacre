use super::*;
use nacre_codec::{BoundedString, Network, SortedSet};
use nacre_exam::{Fixture, ObjectKind};
use nacre_model::Profile;
use nacre_rules::{
    DEFINITION_PATHS, GenesisBundle, GenesisDocuments, PoolCommitments,
    outcome::{ExamBridge, Family, FamilyClass},
};

const REPORT: &[u8] = b"isolated measurement report\n";
const SPEC: &[u8] = b"isolated predecessor/successor difference, rights and sourcing\n";
const REPORT2: &[u8] = b"isolated follow-up report\n";
const SPEC2: &[u8] = b"isolated follow-up difference, rights and sourcing\n";

struct Source<'a> {
    base: &'a nacre_replay::TraceFile,
    pool: Option<(Hash, Vec<u8>)>,
}

impl CatalogSource for Source<'_> {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        let wire = match &self.pool {
            Some((id, raw)) if key == ObjectKey::new(ObjectKind::Pool, *id) => Some(raw.as_slice()),
            _ => self
                .base
                .get(key.kind.name(), &key.id)
                .map(|row| row.wire()),
        };
        Ok(wire.filter(|raw| raw.len() <= max).map(<[u8]>::to_vec))
    }
}

fn stage_must_reuse(
    _: CatalogPins,
    _: &Environment,
    _: &mut CatalogRecording<'_, '_>,
) -> nacre_exam::Result<Catalog<Fixture>> {
    panic!("unchanged stored catalog was traversed again");
}

fn policy1_pool(stored: &[u8], registry: &Registry) -> Vec<u8> {
    let mut raw = stored.to_vec();
    raw[..5].copy_from_slice(&[3, 0, 0, 1, 0]);
    raw.extend(registry.encode_extension().unwrap());
    raw
}

struct Setup<'a> {
    env: Environment,
    parent: Snapshot<Fixture>,
    source: Source<'a>,
    base: RuleSet,
    next: RuleSet,
    bridge: ExamBridge,
    second_pool: Hash,
    second_registry: Registry,
    _scratch: Scratch,
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Setup<'_> {
    fn new(report: &[u8], spec: &[u8]) -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let scratch = Scratch(std::env::temp_dir().join(format!(
            "nacre-r2-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        )));
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        static DATA: std::sync::OnceLock<nacre_replay::TraceFile> = std::sync::OnceLock::new();
        let archive = DATA.get_or_init(|| nacre_replay::fixture_genesis_objects(&root).unwrap());
        let pool_id = nacre_replay::parse_hash(
            "33ddf94a552d2ec0eaa9ef94740966382c772ab01f72f4213502a57950fa7c70",
        )
        .unwrap();
        let suites_id = nacre_replay::parse_hash(
            "576572a7b6a6dc04b09f724605a40137791f6934d7bdd745b8783f0fd8253f7c",
        )
        .unwrap();
        let pool = archive.get("Pool", &pool_id).unwrap().wire();
        let suites = archive.get("Suites", &suites_id).unwrap().wire();

        let mut families = Registry::launch().families().to_vec();
        families[0].enabled = true;
        families[3].enabled = true;
        let registry = Registry::new(families.clone()).unwrap();
        families[0].enabled = false;
        families.push(Family {
            id: 32,
            generator: 1,
            class: FamilyClass::Short,
            enabled: true,
        });
        let second_registry = Registry::new(families).unwrap();
        let first = policy1_pool(pool, &registry);
        let first_id = h(HashContext::ExamPool, &first);
        let second_pool = h(HashContext::ExamPool, &policy1_pool(pool, &second_registry));
        let table = ParameterTable::private_tiny();
        let active = ParameterTable::new(
            table
                .rows()
                .iter()
                .cloned()
                .map(|mut row| {
                    match (row.file, row.name.as_str()) {
                        (5, "OutcomeEnabled") => row.value = 1,
                        (6, "Version") => {
                            row.value = 7;
                            row.low = 7;
                            row.high = 7;
                        }
                        _ => {}
                    }
                    row
                })
                .collect(),
        )
        .unwrap();
        let approvals = vec![
            bridge::Approval {
                prior_pool: pool_id,
                pool: first_id,
                spec: h(HashContext::UpgradeSpec, spec),
                evidence: h(HashContext::UpgradeSpec, report),
                prior_parameters: table.hash(),
                parameters: active.hash(),
                registry,
            },
            bridge::Approval {
                prior_pool: first_id,
                pool: second_pool,
                spec: h(HashContext::UpgradeSpec, SPEC2),
                evidence: h(HashContext::UpgradeSpec, REPORT2),
                prior_parameters: active.hash(),
                parameters: active.hash(),
                registry: second_registry.clone(),
            },
        ];
        let spec_root = root.join("spec");
        let mut definitions =
            DEFINITION_PATHS.map(|path| std::fs::read(spec_root.join(path)).unwrap());
        definitions[10].extend(b"\n## Isolated profile test pins\n");
        for pin in &approvals {
            let ids = [
                pin.prior_pool,
                pin.pool,
                pin.evidence,
                pin.spec,
                pin.prior_parameters,
                pin.parameters,
            ];
            for (index, id) in ids.iter().enumerate() {
                if index > 0 {
                    definitions[10].push(b' ');
                }
                for byte in id {
                    definitions[10].extend(format!("{byte:02x}").as_bytes());
                }
            }
            definitions[10].push(b'\n');
        }
        let decisions = std::fs::read(spec_root.join("README.md")).unwrap();
        let documents =
            GenesisDocuments::from_raw(&decisions, definitions.each_ref().map(Vec::as_slice))
                .unwrap();
        let bundle = GenesisBundle::build(
            Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
            1_800_000_000_000,
            Profile::NacreTiny,
            &documents,
            &table,
            PoolCommitments::from_raw(pool, suites).unwrap(),
        )
        .unwrap();
        let node = Coordinator::fixture(
            &scratch.0,
            &bundle.genesis,
            &table,
            Source {
                base: archive,
                pool: None,
            },
            vec![],
        )
        .unwrap();
        let mut parent = (*node.tip()).clone();
        drop(node);
        let env = Environment {
            capacity_source: Arc::new(capacity::Host),
            store: Store::open(scratch.0.join("model")).unwrap(),
            tokenizer: None,
            rules: Arc::clone(&parent.rules),
            upgrade_objects: Objects::open(&scratch.0).unwrap(),
            recovering: false,
            network: bundle.genesis.network,
            zero_model: bundle.genesis.zero_model,
            scoring: Arc::new(crate::node::scoring::backend::NodeScoring::new()),
        };
        let objects = &env.upgrade_objects;
        let tokenizer = PathBuf::from(
            std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
                .expect("set NACRE_TEXT_TOKENIZER_DIR to the pinned tokenizer bundle"),
        );
        for pin in ARTIFACTS {
            std::fs::copy(tokenizer.join(pin.name), objects.dir.join(pin.name)).unwrap();
        }
        for (entry, raw) in documents.formats().catalog().iter().zip(&definitions) {
            objects.put(44, entry.definition, raw).unwrap();
        }
        let base = bundle.rules;
        objects.put(41, base.hash(), &base.encode_to_vec()).unwrap();
        objects
            .put(42, base.formats, &documents.formats().encode_to_vec())
            .unwrap();
        objects
            .put(32, active.hash(), &active.encode_to_vec())
            .unwrap();
        let scorer = ScorerBundle::pinned().unwrap();
        for (kind, name, id) in [
            (33, "RewardTable", base.reward_table),
            (34, "Tokenizer", base.tokenizer),
            (36, "Scorer", base.scorer),
            (37, "Coefficients", nacre_rules::COEFFICIENTS_HASH),
            (38, "InverseRoot", scorer.inverse_root_id()),
        ] {
            objects
                .put(kind, id, archive.get(name, &id).unwrap().wire())
                .unwrap();
        }
        objects.put(43, approvals[0].spec, spec).unwrap();
        objects.put(43, approvals[0].evidence, report).unwrap();
        let exam_bridge = ExamBridge {
            prior: base.hash(),
            pool: first_id,
            evidence: approvals[0].evidence,
        };
        let next = RuleSet {
            predecessor: base.hash(),
            bridge: Some(exam_bridge.hash()),
            pool: first_id,
            spec_hash: approvals[0].spec,
            parameters: active.hash(),
            ..base.clone()
        };
        parent.catalog_stage = stage_must_reuse;
        parent
            .upgrades
            .set_test_exam_definition(bridge::Definition {
                formats: base.formats,
                approvals,
                family_definitions: [(32, 1, 0)].into(),
            });
        Self {
            env,
            parent,
            source: Source {
                base: archive,
                pool: Some((first_id, first)),
            },
            base,
            next,
            bridge: exam_bridge,
            second_pool,
            second_registry,
            _scratch: scratch,
        }
    }

    fn proposal(
        &self,
        next: &RuleSet,
        kind: ProposalKind,
        extra: Option<Hash>,
        omit: Option<Hash>,
    ) -> Proposal {
        self.env
            .upgrade_objects
            .put(41, next.hash(), &next.encode_to_vec())
            .unwrap();
        let roots: BTreeSet<_> = [
            next.hash(),
            next.pool,
            next.guards,
            next.spec_hash,
            next.formats,
            next.parameters,
            next.tokenizer,
            next.scorer,
            next.reward_table,
        ]
        .into_iter()
        .chain(next.bridge)
        .chain(extra)
        .filter(|id| Some(*id) != omit)
        .collect();
        Proposal {
            kind,
            title: BoundedString::new("profile".into()).unwrap(),
            spec: next.spec_hash,
            base: self.base.hash(),
            successor: next.hash(),
            artifact: None,
            roots: SortedSet::new(roots.into_iter().collect()).unwrap(),
            bit: 1,
            start: 4033,
            timeout: 6049,
            activation_delay: 1,
        }
    }

    fn stage(
        &mut self,
        proposal: &Proposal,
        attempted: &mut Attempted<'_>,
    ) -> Result<Staged<Fixture>> {
        self.env
            .stage_proposal(&self.parent, proposal, &mut self.source, attempted)
    }

    fn store_bridge(&self, raw: &[u8]) -> RuleSet {
        let id = h(HashContext::ExamBridge, raw);
        self.env.upgrade_objects.put(73, id, raw).unwrap();
        RuleSet {
            bridge: Some(id),
            ..self.next.clone()
        }
    }

    fn ordinary(&self) -> Proposal {
        self.proposal(
            &RuleSet {
                predecessor: self.base.hash(),
                spec_hash: self.next.spec_hash,
                ..self.base.clone()
            },
            ProposalKind::RuleData,
            None,
            None,
        )
    }
}

#[test]
fn closure_matches_reference_and_rechecks_custody() {
    let mut setup = Setup::new(REPORT, SPEC);
    let next = setup.store_bridge(&setup.bridge.encode_to_vec());
    let proposal = setup.proposal(&next, ProposalKind::Rules, None, None);
    let mut attempted = Attempted::new(&setup.parent.rules.order);
    let staged = setup.stage(&proposal, &mut attempted).unwrap();
    assert_eq!(
        staged.rules.order.historical_profile(),
        Some(crate::parameters::profile::HistoricalProfile::Active)
    );
    assert!(!setup.parent.rules.table.outcome_enabled());

    let visits = staged.visits().collect::<Vec<_>>();
    assert_eq!(visits.len(), 7_341);
    assert_eq!(
        visits.iter().map(|(_, length)| length).sum::<u64>(),
        24_321_678
    );
    assert_eq!(
        visits
            .iter()
            .map(|(_, length)| length.div_ceil(PART))
            .sum::<u64>(),
        7_360
    );
    let mut encoded = Vec::new();
    for &((kind, id), bytes) in &visits {
        kind.encode(&mut encoded);
        id.encode(&mut encoded);
        bytes.encode(&mut encoded);
    }
    assert_eq!(
        h(HashContext::UpgradeSpec, &encoded),
        nacre_replay::parse_hash(
            "197f08ba934f7fcb52cc92dc192e52dd8af4afd93cfbf1ee5c1a6cc427e58585"
        )
        .unwrap(),
    );
    let inventory = visits.iter().copied().collect::<Inventory>();
    assert_eq!(inventory, *attempted.lengths());
    assert_eq!(
        setup
            .stage(&proposal, &mut attempted)
            .unwrap()
            .visits()
            .collect::<Vec<_>>(),
        visits
    );
    assert_eq!(inventory, *attempted.lengths());

    let mut book = setup.parent.upgrades.clone();
    book.post(&proposal, staged, &setup.parent.rules.order)
        .unwrap();
    assert_ne!(
        book.commitment(proposal.base).unwrap(),
        setup.parent.upgrades.commitment(proposal.base).unwrap()
    );
    let live = &book.live[&proposal.bit];
    let report_key = (43, setup.bridge.evidence);
    let path = setup.env.upgrade_objects.path(report_key);
    std::fs::write(&path, b"wrong bytes").unwrap();
    assert!(matches!(
        setup
            .env
            .reuse_proposal(&setup.parent, &proposal, live, &mut setup.source),
        Err(Failure::Pending)
    ));
    std::fs::write(path, REPORT).unwrap();
    assert!(matches!(
        setup
            .env
            .reuse_proposal(&setup.parent, &proposal, live, &mut setup.source),
        Err(Failure::Unsupported)
    ));
}

#[test]
fn charges_invalid_bridge_roles_and_checks_only_direct_roots() {
    let mut setup = Setup::new(REPORT, SPEC);
    let correct = setup.store_bridge(&setup.bridge.encode_to_vec());
    for (field, message) in [
        (2, "exam bridge predecessor"),
        (34, "exam bridge Pool"),
        (66, "exam bridge evidence pin"),
        (0, "wire version"),
        (98, "outcome bridge conversion"),
        (99, "outcome bridge conversion"),
    ] {
        let mut raw = setup.bridge.encode_to_vec();
        raw[field] ^= 2;
        let next = setup.store_bridge(&raw);
        let proposal = setup.proposal(&next, ProposalKind::Rules, None, None);
        let mut cumulative = Attempted::new(&setup.parent.rules.order);
        let outcome = setup.stage(&proposal, &mut cumulative);
        if field == 0 {
            assert!(matches!(outcome, Err(Failure::Encoding(_))));
        } else {
            assert!(
                matches!(outcome, Err(Failure::Invalid(reason) | Failure::Encoding(Error::InvalidValue(reason))) if reason == message)
            );
        }
        assert_eq!(cumulative.lengths()[&(73, next.bridge.unwrap())], 100);
        assert!(
            !cumulative
                .lengths()
                .contains_key(&(43, setup.bridge.evidence))
        );
    }
    for (extra, missing) in [(Some(setup.bridge.evidence), None), (None, correct.bridge)] {
        let proposal = setup.proposal(&correct, ProposalKind::Rules, extra, missing);
        let mut attempted = Attempted::new(&setup.parent.rules.order);
        assert!(matches!(
            setup.stage(&proposal, &mut attempted),
            Err(Failure::Invalid("proposal direct roots"))
        ));
        assert_eq!(
            attempted.lengths().keys().copied().collect::<Vec<_>>(),
            [(41, proposal.successor)]
        );
    }
    let raw = setup.bridge.encode_to_vec();
    for (wire, expected) in [
        (&raw[..99], "truncated"),
        (&[raw.as_slice(), &[0]].concat(), "oversized"),
    ] {
        let next = setup.store_bridge(wire);
        let proposal = setup.proposal(&next, ProposalKind::Rules, None, None);
        let mut attempted = Attempted::new(&setup.parent.rules.order);
        let outcome = setup.stage(&proposal, &mut attempted);
        match expected {
            "truncated" => assert!(matches!(outcome, Err(Failure::Encoding(_)))),
            _ => assert!(matches!(
                outcome,
                Err(Failure::Invalid("staged object length"))
            )),
        }
        assert_eq!(
            attempted.lengths()[&(73, next.bridge.unwrap())],
            wire.len() as u64
        );
    }
    let proposal = setup.proposal(&correct, ProposalKind::Rules, None, None);
    let mut attempted = Attempted::new(&setup.parent.rules.order);
    setup.parent.upgrades.exam_definition = None;
    assert!(matches!(
        setup.stage(&proposal, &mut attempted),
        Err(Failure::Invalid("no approved answer credit activation"))
    ));
    assert_eq!(attempted.lengths().len(), 1);
}

#[test]
fn report_length_encoding_and_repeated_typed_edge() {
    for (report, valid) in [
        (vec![], false),
        (vec![0xff], false),
        (vec![b'x'], true),
        (vec![b'x'; PART as usize - 1], true),
        (vec![b'x'; PART as usize], true),
        (vec![b'x'; PART as usize + 1], false),
    ] {
        // The first valid report is also the spec document. Both edges share one visit.
        let spec = if report.len() == 1 && valid {
            report.as_slice()
        } else {
            SPEC
        };
        let mut setup = Setup::new(&report, spec);
        let next = setup.store_bridge(&setup.bridge.encode_to_vec());
        let proposal = setup.proposal(&next, ProposalKind::Rules, None, None);
        let mut attempted = Attempted::new(&setup.parent.rules.order);
        let outcome = setup.stage(&proposal, &mut attempted);
        let evidence = (43, setup.bridge.evidence);
        assert_eq!(attempted.lengths()[&evidence], report.len() as u64);
        if valid {
            assert_eq!(
                outcome
                    .unwrap()
                    .visits()
                    .filter(|(key, _)| *key == evidence)
                    .count(),
                1
            );
        } else {
            assert!(matches!(
                outcome,
                Err(Failure::Invalid(
                    "upgrade document" | "staged object length"
                ))
            ));
        }
    }
}

#[test]
fn attempted_union_and_ordinary_ruledata() {
    let mut setup = Setup::new(REPORT, SPEC);
    let next = setup.store_bridge(&setup.bridge.encode_to_vec());
    let proposal = setup.proposal(&next, ProposalKind::Rules, None, None);
    let ordinary = setup.ordinary();
    let mut attempted = Attempted::new(&setup.parent.rules.order);
    let ruledata = setup.stage(&ordinary, &mut attempted).unwrap();
    assert!(ruledata.check_support().is_ok());
    assert!(!ruledata.rules.table.outcome_enabled());
    let staged = setup.stage(&proposal, &mut attempted).unwrap();
    let staged_inventory = staged.visits().collect::<Inventory>();
    let extra: Vec<_> = attempted
        .lengths()
        .keys()
        .filter(|key| !staged_inventory.contains_key(key))
        .copied()
        .collect();
    assert_eq!(
        extra,
        [
            (30, setup.base.pool),
            (32, setup.base.parameters),
            (41, ordinary.successor)
        ]
    );

    let mut bounded = Attempted::new(&setup.parent.rules.order);
    bounded.caps.objects = staged.visits().count() as u128;
    bounded.remaining = bounded.caps;
    setup.stage(&ordinary, &mut bounded).unwrap();
    assert!(matches!(
        setup.stage(&proposal, &mut bounded),
        Err(Failure::Invalid(CONSENSUS_STAGE_BLOCK))
    ));
    assert_eq!(bounded.lengths().len() as u128, bounded.caps.objects);

    let pool = setup.source.pool.take().unwrap();
    let mut pending = Attempted::new(&setup.parent.rules.order);
    assert!(matches!(
        setup.stage(&proposal, &mut pending),
        Err(Failure::Pending)
    ));
    assert!(!pending.lengths().contains_key(&(30, pool.0)));
    setup.source.pool = Some((pool.0, b"wrong Pool copy".to_vec()));
    assert!(matches!(
        setup.stage(&proposal, &mut pending),
        Err(Failure::Pending)
    ));
    assert!(!pending.lengths().contains_key(&(30, pool.0)));
    setup.source.pool = Some(pool);
    setup.stage(&proposal, &mut pending).unwrap();
}

#[test]
fn active_registry_continuity_and_no_downgrade() {
    let setup = Setup::new(REPORT, SPEC);
    let prior = &setup.next;
    let active = setup.parent.upgrades.exam_definition.as_deref().unwrap();
    let previous_roster = &active.approvals[0].registry;
    let next = RuleSet {
        predecessor: prior.hash(),
        pool: setup.second_pool,
        spec_hash: h(HashContext::UpgradeSpec, SPEC2),
        bridge: Some([9; 32]),
        ..prior.clone()
    };
    let mut proposal = setup.proposal(&next, ProposalKind::Rules, None, None);
    proposal.base = prior.hash();
    let changed = bridge::Selection::from_predecessor(
        Some(active),
        Some(previous_roster),
        &proposal,
        prior,
        &next,
    )
    .unwrap();
    assert_eq!(changed.registry(), Some(&setup.second_registry));
    assert_eq!(
        changed.approval.unwrap().evidence,
        h(HashContext::UpgradeSpec, REPORT2)
    );

    let downgrade = RuleSet {
        bridge: None,
        pool: setup.base.pool,
        parameters: setup.base.parameters,
        ..next
    };
    assert!(matches!(
        bridge::Selection::from_predecessor(
            Some(active),
            Some(previous_roster),
            &proposal,
            prior,
            &downgrade
        ),
        Err(Failure::Invalid("outcome Pool change requires a bridge"))
    ));
    let membership = RuleSet {
        parameters: prior.parameters,
        ..downgrade
    };
    proposal.kind = ProposalKind::RuleData;
    let selected = bridge::Selection::from_predecessor(
        Some(active),
        Some(previous_roster),
        &proposal,
        prior,
        &membership,
    )
    .unwrap();
    assert_eq!(selected.registry(), Some(previous_roster));
    assert!(matches!(
        selected.check_table(&ParameterTable::active(), &ParameterTable::default()),
        Err(Failure::Invalid("parameter and Pool policy mismatch"))
    ));
}
