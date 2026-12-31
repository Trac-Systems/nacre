use super::*;
use nacre_codec::{BoundedBytes, BoundedString, List, Network, SortedSet, VarU64, hash_object};
use nacre_exam::{
    Blob, ExamHistory, ExamTrial, Fixture, Opening, Pool, Problem, Shard, Source, View,
};
use nacre_model::Profile;
use nacre_rules::{
    GenesisBundle, GenesisDocuments, PoolCommitments,
    outcome::{ExamBridge, Plan},
};

const SPEC: &[u8] = b"Isolated catalog and measurement definition.";
const REPORT: &[u8] = b"Isolated catalog exclusion and measurement fixture.";

type Extra = BTreeMap<ObjectKey, Vec<u8>>;

fn data() -> &'static nacre_replay::TraceFile {
    static DATA: std::sync::OnceLock<nacre_replay::TraceFile> = std::sync::OnceLock::new();
    DATA.get_or_init(|| nacre_replay::fixture_genesis_objects(root()).unwrap())
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixture_raw(kind: ObjectKind, id: Hash) -> &'static [u8] {
    data().get(kind.name(), &id).unwrap().wire()
}

fn publisher(extra: Extra) -> impl CatalogSource {
    move |key: ObjectKey, max| {
        let wire = extra
            .get(&key)
            .map(Vec::as_slice)
            .or_else(|| data().get(key.kind.name(), &key.id).map(|row| row.wire()));
        Ok(wire.filter(|raw| raw.len() <= max).map(<[u8]>::to_vec))
    }
}

fn base_pins() -> CatalogPins {
    CatalogPins {
        pool: nacre_replay::parse_hash(
            "33ddf94a552d2ec0eaa9ef94740966382c772ab01f72f4213502a57950fa7c70",
        )
        .unwrap(),
        suites: nacre_replay::parse_hash(
            "576572a7b6a6dc04b09f724605a40137791f6934d7bdd745b8783f0fd8253f7c",
        )
        .unwrap(),
        tokenizer: nacre_text::TOKENIZER_ID,
    }
}

fn roster() -> Arc<Registry> {
    let mut families = Registry::launch().families().to_vec();
    families[0].enabled = true;
    families[3].enabled = true;
    Arc::new(Registry::new(families).unwrap())
}

fn pool3(old: &[u8], registry: &Registry) -> Vec<u8> {
    let mut raw = vec![3, 0, 0, 1, 0];
    raw.extend_from_slice(&old[5..]);
    raw.extend(registry.encode_extension().unwrap());
    raw
}

fn private_net() -> Network {
    Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap()
}

fn zero_model() -> Hash {
    Manifest::genesis(Profile::NacreTiny).unwrap().model_hash()
}

fn load(
    pins: CatalogPins,
    extra: Extra,
    policy: Option<Policy1>,
) -> nacre_exam::Result<Catalog<Fixture>> {
    Catalog::stage_fixture_with_policy(
        pins,
        private_net(),
        zero_model(),
        &mut publisher(extra),
        policy,
    )
}

fn load_pool(
    raw: Vec<u8>,
    registry: Arc<Registry>,
    counterparts: &[Hash],
) -> nacre_exam::Result<Catalog<Fixture>> {
    let key = ObjectKey::from_wire(ObjectKind::Pool, &raw);
    load(
        CatalogPins {
            pool: key.id,
            ..base_pins()
        },
        BTreeMap::from([(key, raw)]),
        Some(Policy1::new(
            registry,
            Arc::new(counterparts.iter().copied().collect()),
        )),
    )
}

fn expected_ordinals(base: &Catalog<Fixture>, seed: Hash, pool: Hash) -> Vec<u32> {
    let mut selected = Vec::new();
    for (kind, quota) in nacre_codec::exam::QUOTAS.into_iter().enumerate() {
        let mut order: Vec<_> = (0..base.bucket(kind as u8).unwrap().len() as u32).collect();
        for i in 0..quota {
            let key = [
                &1u16.to_le_bytes()[..],
                &seed,
                &pool,
                &[0, kind as u8],
                &i.to_le_bytes(),
            ]
            .concat();
            let digest = h(HashContext::ExamDraw, &key);
            let word = u64::from_le_bytes(digest[..8].try_into().unwrap());
            let j = i as usize
                + ((u128::from(word) * (order.len() - i as usize) as u128) >> 64) as usize;
            order.swap(i as usize, j);
            selected.push(order[i as usize]);
        }
    }
    selected
}

#[test]
fn draw_preserves_stored_selection_under_the_selected_commitment() {
    let prior = load(base_pins(), Extra::new(), None).unwrap();
    let guard = prior.entry(24, 0).unwrap().entry.family;
    let registry = roster();
    let raw = pool3(fixture_raw(ObjectKind::Pool, prior.pins().pool), &registry);
    let next = load_pool(raw.clone(), Arc::clone(&registry), &[guard]).unwrap();
    assert_eq!(next.pins().pool, h(HashContext::ExamPool, &raw));
    assert_ne!(prior.pins().pool, next.pins().pool);
    assert_eq!(prior.difference(&next).next(), None);
    assert_eq!(guard, next.entry(24, 0).unwrap().entry.family);
    assert_eq!(registry.weight(1).unwrap(), (0, 1));
    assert_eq!(registry.weight(3).unwrap(), (1, 32));

    let seed = [0x42; 32];
    let legacy = prior.migration_draw(seed).unwrap();
    let migration = next.migration_draw(seed).unwrap();
    let plan = Plan::new(&registry, 1, vec![0; 32]).unwrap();
    let regular = next.draw_with_plan(seed, &plan).unwrap();
    assert!(next.draw(seed).is_err());
    assert!(prior.draw_with_plan(seed, &plan).is_err());
    assert_eq!(migration.pool(), next.pins().pool);
    assert_eq!(
        regular.pool(),
        View::new(next.pins().pool, &[]).unwrap().hash()
    );
    assert_eq!(regular.schedule().unwrap().rows(), 1624);
    assert_eq!(migration.schedule().unwrap().rows(), 1544);
    assert_eq!(regular.generated_job(1544).unwrap().family, 0);
    assert_eq!(regular.generated_job(1559).unwrap().ordinal, 15);
    assert_eq!(regular.generated_job(1560).unwrap().family, 3);
    assert!(regular.generated_job(1543).is_err());
    assert!(regular.generated_job(1624).is_err());
    assert_ne!(legacy.items(), migration.items());

    // Independently encoded by the Python reference with the same fixture.
    for (draw, expected) in [
        (
            &legacy,
            "0913662560c7c495f09efe164b6919685283bd9148f22f22e12867b0ea883351",
        ),
        (
            &migration,
            "672e009145b02236194553ca27300f90f6eea19bc89aa95227e2de435ecd34ed",
        ),
        (
            &regular,
            "5d6475ae8adf14af2f00fa2a55f2f746b0e19681f1abbcecc04b8d3106d47c9f",
        ),
    ] {
        assert_eq!(draw.hash(), nacre_replay::parse_hash(expected).unwrap());
        let ordinals = expected_ordinals(&prior, seed, draw.pool());
        for (item, ordinal) in draw.items().iter().zip(ordinals) {
            assert_eq!(item.ordinal, ordinal);
            assert_eq!(
                item.row.family,
                prior.entry(item.row.kind, ordinal).unwrap().entry.family
            );
        }
        let bytes = draw.encode_to_vec();
        let version = u16::from_le_bytes(bytes[..2].try_into().unwrap());
        assert_eq!(bytes.len(), if version == 1 { 112780 } else { 112819 });
        draw.verify_receipt(&bytes).unwrap();
        let mut bad = bytes.clone();
        bad[2] ^= 1;
        assert!(draw.verify_receipt(&bad).is_err());
        assert!(draw.verify_receipt(&bytes[..bytes.len() - 1]).is_err());
    }
    assert!(migration.verify_receipt(&legacy.encode_to_vec()).is_err());
}

#[test]
fn catalog_rejects_missing_registry_members_and_stored_paid_material() {
    let registry = roster();
    let stored = fixture_raw(ObjectKind::Pool, base_pins().pool);
    let raw = pool3(stored, &registry);
    let count = stored.len() + 18;
    let first_disabled_share = count + 1 + 12 + 11;

    let mut deleted = raw.clone();
    deleted[count] -= 1;
    deleted.drain(count + 1 + 12..count + 1 + 24);
    let mut changed_share = raw.clone();
    changed_share[first_disabled_share] = 1;
    let mut invalid_share = raw.clone();
    invalid_share[first_disabled_share] = 2;
    for malformed in [
        deleted,
        changed_share,
        invalid_share,
        raw[..raw.len() - 1].to_vec(),
        [raw.clone(), vec![0]].concat(),
    ] {
        assert!(matches!(
            load_pool(malformed, Arc::clone(&registry), &[]),
            Err(nacre_exam::Error::Codec(_))
        ));
    }
    for kind in [24, 25, 26] {
        let encoded = Shard {
            kind,
            entries: List::new(vec![]).unwrap(),
        }
        .encode_to_vec();
        assert_eq!(Shard::decode_exact(&encoded).is_ok(), kind == 24);
    }

    let legacy = load(base_pins(), Extra::new(), None).unwrap();
    let guard = legacy.entry(24, 0).unwrap().entry.problem;
    let guard_raw = fixture_raw(ObjectKind::Problem, guard);
    let guard = Problem::decode_exact(guard_raw).unwrap();
    for kind in [25, 26] {
        let mut malformed = guard_raw.to_vec();
        malformed[34 + guard.sources.encode_to_vec().len()] = kind;
        assert!(matches!(
            Problem::decode_exact(&malformed),
            Err(Error::InvalidValue("Problem kind"))
        ));
    }
    let mut pool = Pool::decode_exact(stored).unwrap();
    let mut buckets = pool.loss.into_inner();
    let mut shard = Shard::decode_exact(fixture_raw(
        ObjectKind::Shard,
        buckets[0].shards.as_slice()[0],
    ))
    .unwrap();
    let mut entries = shard.entries.into_inner();
    let mut problem = fixture_raw(ObjectKind::Problem, entries[0].problem).to_vec();
    let decoded = Problem::decode_exact(&problem).unwrap();
    problem[34 + decoded.sources.encode_to_vec().len()] = 25;
    let problem_key = ObjectKey::from_wire(ObjectKind::Problem, &problem);
    entries[0].problem = problem_key.id;
    shard.entries = List::new(entries).unwrap();
    let shard = shard.encode_to_vec();
    let shard_key = ObjectKey::from_wire(ObjectKind::Shard, &shard);
    buckets[0].shards = List::new(vec![shard_key.id]).unwrap();
    pool.loss = List::new(buckets).unwrap();
    let invalid_pool = pool3(&pool.encode_to_vec(), &registry);
    let pool_key = ObjectKey::from_wire(ObjectKind::Pool, &invalid_pool);
    assert!(matches!(
        load(
            CatalogPins {
                pool: pool_key.id,
                ..base_pins()
            },
            Extra::from([
                (pool_key, invalid_pool),
                (shard_key, shard),
                (problem_key, problem)
            ]),
            Some(Policy1::new(Arc::clone(&registry), Arc::default())),
        ),
        Err(nacre_exam::Error::Codec(Error::InvalidValue(
            "Problem kind"
        ))),
    ));

    for kind in [0, 16, 17, 24] {
        let entry = legacy.entry(kind, 0).unwrap();
        let problem =
            Problem::decode_exact(fixture_raw(ObjectKind::Problem, entry.entry.problem)).unwrap();
        let original = Source::decode_exact(fixture_raw(
            ObjectKind::Source,
            problem.sources.as_slice()[0],
        ))
        .unwrap()
        .original;
        for excluded in [entry.entry.family, original] {
            let result = load_pool(raw.clone(), Arc::clone(&registry), &[excluded]);
            if kind < 17 {
                assert!(matches!(
                    result,
                    Err(nacre_exam::Error::Invalid(
                        "stored outcome counterpart in paid material"
                    ))
                ));
            } else {
                assert_eq!(result.unwrap().entry(kind, 0), Some(entry));
            }
        }
    }
}

fn opening(pool: Hash, bytes: &[u8], tx_version: u16) -> (Hash, Vec<u8>, Hash) {
    let blob = |data: &[u8]| Blob {
        data: BoundedBytes::new(data.to_vec()).unwrap(),
    };
    let original = blob(bytes);
    let notices = blob(b"isolated notices");
    let provenance = blob(b"isolated provenance");
    let blob_id = |blob: &Blob| hash_object(HashContext::ExamBlob, blob);
    let string = |v: &str| v.to_string();
    let source = Source {
        corpus: BoundedString::new(string("isolated")).unwrap(),
        uri: BoundedString::new(string("urn:isolated")).unwrap(),
        revision: BoundedString::new(string("1")).unwrap(),
        license: BoundedString::new(string("CC0-1.0")).unwrap(),
        license_uri: BoundedString::new(string("urn:license")).unwrap(),
        notices: blob_id(&notices),
        provenance: blob_id(&provenance),
        original: blob_id(&original),
        transform: BoundedString::new(string("verbatim")).unwrap(),
    };
    let mut tx = tx_version.encode_to_vec();
    tx.extend_from_slice(&[0; 8 + 32 + 2 + 8 + 2 + 16 + 16 + 8 + 8 + 1]);
    tx.extend_from_slice(&[1, 57]);
    tx.extend_from_slice(&[0; 64]);
    pool.encode(&mut tx);
    0u8.encode(&mut tx);
    source.encode(&mut tx);
    original.encode(&mut tx);
    notices.encode(&mut tx);
    provenance.encode(&mut tx);
    VarU64(bytes.len() as u64).encode(&mut tx);
    for _ in bytes {
        11u32.encode(&mut tx);
    }
    1u128.encode(&mut tx);
    tx.push(0);
    (h(HashContext::Tx, &tx), tx, source.original)
}

#[test]
fn view_rejects_counterpart_posts_and_checks_active_opening_version() {
    let registry = roster();
    let raw = pool3(fixture_raw(ObjectKind::Pool, base_pins().pool), &registry);
    let pool = h(HashContext::ExamPool, &raw);
    let text = vec![b'Q'; 200];
    let (id, tx, excluded) = opening(pool, &text, 2);
    let base = load_pool(raw, Arc::clone(&registry), &[excluded]).unwrap();
    let trial = ExamTrial {
        anchor: [9; 32],
        start: 1,
        trial: 0,
        draw_height: 5,
    };
    let mut history = ExamHistory::new(base);
    assert!(
        history
            .duplicate(excluded, [0; 32], &[11; 200], &mut publisher(Extra::new()))
            .unwrap()
    );
    assert!(
        history
            .duplicate([0; 32], excluded, &[11; 200], &mut publisher(Extra::new()))
            .unwrap()
    );
    let record = Opening {
        height: 3,
        index: 0,
        tx: &tx,
        tx_version: 2,
    };
    assert!(matches!(
        history.record_view(trial, &[id], |_| Ok(Some(record.clone()))),
        Err(nacre_exam::Error::Invalid(
            "stored outcome counterpart in opening"
        ))
    ));
    assert!(history.view(trial).is_none());
    let (wrong_id, wrong, _) = opening(pool, &[b'R'; 200], 1);
    assert!(
        history
            .record_view(trial, &[wrong_id], |_| Ok(Some(Opening {
                tx: &wrong,
                ..record
            })))
            .is_err()
    );
    let (allowed_id, allowed, _) = opening(pool, &[b'R'; 200], 2);
    let frozen = Plan::initial(&registry);
    let seed = [5; 32];
    let empty = history.active().draw_with_plan(seed, &frozen).unwrap();
    let view = history
        .record_view(trial, &[allowed_id], |_| {
            Ok(Some(Opening {
                tx: &allowed,
                ..record
            }))
        })
        .unwrap();
    assert_eq!(view.view().base(), pool);
    assert_eq!(view.view().posts(), [allowed_id]);
    let draw = view.draw_with_plan(seed, &frozen).unwrap();
    assert_ne!(draw.hash(), empty.hash());
    assert!(draw.verify_receipt(&empty.encode_to_vec()).is_err());
}

fn proposal(env: &Environment, next: &RuleSet, kind: ProposalKind) -> Proposal {
    env.upgrade_objects
        .put(41, next.hash(), &next.encode_to_vec())
        .unwrap();
    let roots = BTreeSet::from([
        next.hash(),
        next.pool,
        next.guards,
        next.spec_hash,
        next.formats,
        next.parameters,
        next.tokenizer,
        next.scorer,
        next.reward_table,
    ]);
    Proposal {
        kind,
        title: BoundedString::new("Isolated catalog change".into()).unwrap(),
        spec: next.spec_hash,
        base: next.predecessor,
        successor: next.hash(),
        artifact: None,
        roots: SortedSet::new(
            roots
                .into_iter()
                .chain(next.bridge)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
        )
        .unwrap(),
        bit: 1,
        start: 4033,
        timeout: 6049,
        activation_delay: 1,
    }
}

fn stage_definitions(
    env: &Environment,
    bundle: &GenesisBundle,
    definitions: &[Vec<u8>; 16],
    formats: &Formats,
) {
    let objects = &env.upgrade_objects;
    let tokenizer = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    for pin in ARTIFACTS {
        std::fs::copy(tokenizer.join(pin.name), objects.dir.join(pin.name)).unwrap();
    }
    for (entry, raw) in formats.catalog().iter().zip(definitions) {
        objects.put(44, entry.definition, raw).unwrap();
    }
    let base = &bundle.rules;
    objects.put(41, base.hash(), &base.encode_to_vec()).unwrap();
    objects
        .put(42, base.formats, &formats.encode_to_vec())
        .unwrap();
    for (kind, name, id) in [
        (33, "RewardTable", base.reward_table),
        (34, "Tokenizer", base.tokenizer),
        (36, "Scorer", base.scorer),
        (37, "Coefficients", nacre_rules::COEFFICIENTS_HASH),
        (
            38,
            "InverseRoot",
            ScorerBundle::pinned().unwrap().inverse_root_id(),
        ),
    ] {
        objects
            .put(kind, id, data().get(name, &id).unwrap().wire())
            .unwrap();
    }
}

#[test]
fn staging_retains_pool3_through_activation_catalog_reopen_and_ruledata() {
    let root = root();
    let temp = archive::TemporaryDirectory::new(&std::env::temp_dir()).unwrap();
    // The data root is a private child on both platforms: a Windows node
    // refuses a root that inherits an unprotected DACL.
    let data = temp.path().join("node");
    archive::private_dir(&data).unwrap();
    let base = base_pins();
    let stored = fixture_raw(ObjectKind::Pool, base.pool);
    let suite = fixture_raw(ObjectKind::Suites, base.suites);
    let disabled = ParameterTable::private_tiny();
    let enabled = ParameterTable::new(
        disabled
            .rows()
            .iter()
            .cloned()
            .map(|mut row| {
                match (row.file, row.name.as_str()) {
                    (5, "OutcomeEnabled") => row.value = 1,
                    (6, "Version") => (row.low, row.value, row.high) = (7, 7, 7),
                    _ => {}
                }
                row
            })
            .collect(),
    )
    .unwrap();
    let registry = roster();
    let wire = pool3(stored, &registry);
    let active_pool = ObjectKey::from_wire(ObjectKind::Pool, &wire);
    let evidence = h(HashContext::UpgradeSpec, REPORT);
    let spec = h(HashContext::UpgradeSpec, SPEC);
    let mut definitions = nacre_rules::DEFINITION_FILES
        .map(|name| std::fs::read(root.join("spec").join(name)).unwrap());
    definitions[10].extend_from_slice(b"\n## Isolated catalog pins\n");
    for id in [
        base.pool,
        active_pool.id,
        evidence,
        spec,
        disabled.hash(),
        enabled.hash(),
    ] {
        for byte in id {
            definitions[10].extend_from_slice(format!("{byte:02x}").as_bytes());
        }
        definitions[10].push(b'\n');
    }
    let decisions = std::fs::read(root.join("spec/README.md")).unwrap();
    let documents =
        GenesisDocuments::from_raw(&decisions, definitions.each_ref().map(Vec::as_slice)).unwrap();
    let bundle = GenesisBundle::build(
        private_net(),
        1_800_000_000_000,
        Profile::NacreTiny,
        &documents,
        &disabled,
        PoolCommitments::from_raw(stored, suite).unwrap(),
    )
    .unwrap();
    let node = Coordinator::fixture(
        &data,
        &bundle.genesis,
        &disabled,
        publisher(Extra::new()),
        vec![],
    )
    .unwrap();
    let mut parent = (*node.tip()).clone();
    assert!(parent.exams.active().policy1().is_none());
    drop(node);
    let mut env = Environment {
        capacity_source: Arc::new(capacity::Host),
        store: Store::open(data.join("model")).unwrap(),
        tokenizer: None,
        rules: Arc::clone(&parent.rules),
        upgrade_objects: Objects::open(&data).unwrap(),
        recovering: false,
        network: bundle.genesis.network,
        zero_model: bundle.genesis.zero_model,
        scoring: Arc::new(crate::node::scoring::backend::NodeScoring::new()),
    };
    stage_definitions(&env, &bundle, &definitions, documents.formats());
    env.upgrade_objects
        .put(32, enabled.hash(), &enabled.encode_to_vec())
        .unwrap();
    env.upgrade_objects.put(43, evidence, REPORT).unwrap();
    env.upgrade_objects.put(43, spec, SPEC).unwrap();
    let exam_bridge = ExamBridge {
        prior: bundle.rules.hash(),
        pool: active_pool.id,
        evidence,
    };
    env.upgrade_objects
        .put(73, exam_bridge.hash(), &exam_bridge.encode_to_vec())
        .unwrap();
    let next = RuleSet {
        predecessor: bundle.rules.hash(),
        pool: active_pool.id,
        parameters: enabled.hash(),
        spec_hash: spec,
        bridge: Some(exam_bridge.hash()),
        ..bundle.rules
    };
    parent
        .upgrades
        .set_test_exam_definition(bridge::Definition {
            formats: next.formats,
            approvals: vec![bridge::Approval {
                prior_pool: base.pool,
                pool: active_pool.id,
                spec,
                evidence,
                prior_parameters: disabled.hash(),
                parameters: enabled.hash(),
                registry: (*registry).clone(),
            }],
            family_definitions: BTreeSet::new(),
        });
    let guard = parent.exams.active().entry(24, 0).unwrap().entry.family;
    parent.upgrades.counterpart_pins = Arc::new(BTreeMap::from([(
        evidence,
        Arc::new(BTreeSet::from([guard])),
    )]));
    let enable = proposal(&env, &next, ProposalKind::Rules);

    let mut source = archive::CatalogArchive::new(
        &data,
        publisher(BTreeMap::from([(active_pool, wire.clone())])),
        true,
        true,
    )
    .unwrap();
    let staged = env
        .stage_proposal(
            &parent,
            &enable,
            &mut source,
            &mut Attempted::new(&parent.rules.order),
        )
        .unwrap();
    staged.check_support().unwrap();
    assert_eq!(staged.catalog.pins().pool, active_pool.id);
    assert_eq!(
        staged.catalog.usage().objects,
        parent.exams.active().usage().objects
    );
    assert_eq!(
        staged.catalog.usage().bytes,
        parent.exams.active().usage().bytes + 403
    );
    assert_eq!(
        staged
            .visits()
            .filter(|((kind, _), _)| *kind == 30)
            .collect::<Vec<_>>(),
        [((30, active_pool.id), wire.len() as u64)]
    );
    parent
        .upgrades
        .post(&enable, staged, &parent.rules.order)
        .unwrap();
    let live = parent.upgrades.live[&enable.bit].clone();
    source.sync().unwrap();
    drop(source);
    let mut reopened =
        archive::CatalogArchive::new(&data, publisher(Extra::new()), false, true).unwrap();
    let saved = reopened
        .fetch(active_pool, ObjectKind::Pool.max_bytes())
        .unwrap()
        .expect("committed Pool 3 preimage");
    assert!(saved == wire);
    let recovered = env
        .reuse_proposal(&parent, &enable, &live, &mut reopened)
        .unwrap();
    let read = Catalog::stage_fixture_with_policy(
        recovered.catalog.pins(),
        private_net(),
        zero_model(),
        &mut reopened,
        recovered.catalog.policy1().cloned(),
    )
    .unwrap();
    assert_eq!(
        read.migration_draw([4; 32]).unwrap(),
        recovered.catalog.migration_draw([4; 32]).unwrap()
    );
    parent
        .exams
        .activate(10, recovered.catalog, &mut reopened)
        .unwrap();
    parent.upgrades.activate(&live, 10, 0);
    parent.rules = recovered.rules;
    env.rules = Arc::clone(&parent.rules);
    assert_eq!(
        parent
            .upgrades
            .active_catalog
            .as_ref()
            .unwrap()
            .visits()
            .find(|visit| visit.key.kind == ObjectKind::Pool)
            .unwrap()
            .key,
        active_pool
    );
    assert_eq!(parent.exams.catalog_at(9).pins(), base);
    assert_eq!(parent.exams.active().pins().pool, active_pool.id);

    // Remove one surplus member from the first loss bucket with the original roster.
    let mut membership = Pool::decode_exact(stored).unwrap();
    let mut buckets = membership.loss.into_inner();
    let loss = &mut buckets[0];
    let mut shard =
        Shard::decode_exact(fixture_raw(ObjectKind::Shard, loss.shards.as_slice()[0])).unwrap();
    let mut entries = shard.entries.into_inner();
    let removed = entries.pop().unwrap();
    shard.entries = List::new(entries).unwrap();
    let shard_wire = shard.encode_to_vec();
    let shard_key = ObjectKey::from_wire(ObjectKind::Shard, &shard_wire);
    loss.count -= 1;
    loss.shards = List::new(vec![shard_key.id]).unwrap();
    membership.loss = List::new(buckets).unwrap();
    let next_wire = pool3(&membership.encode_to_vec(), &registry);
    let next_key = ObjectKey::from_wire(ObjectKind::Pool, &next_wire);
    let membership_rules = RuleSet {
        predecessor: next.hash(),
        pool: next_key.id,
        bridge: None,
        ..next
    };
    let update = proposal(&env, &membership_rules, ProposalKind::RuleData);
    drop(reopened);
    let mut updated_source = archive::CatalogArchive::new(
        &data,
        publisher(BTreeMap::from([
            (shard_key, shard_wire),
            (next_key, next_wire),
        ])),
        true,
        true,
    )
    .unwrap();
    let staged = env
        .stage_proposal(
            &parent,
            &update,
            &mut updated_source,
            &mut Attempted::new(&parent.rules.order),
        )
        .unwrap();
    staged.check_support().unwrap();
    assert_eq!(staged.catalog.pins().pool, next_key.id);
    assert_eq!(staged.catalog.policy1(), parent.exams.active().policy1());
    assert_eq!(
        parent
            .exams
            .active()
            .difference(&staged.catalog)
            .map(|(id, _, next)| (id, next))
            .collect::<Vec<_>>(),
        [(removed.family, None)]
    );
    assert_eq!(staged.catalog.entry(24, 0).unwrap().entry.family, guard);
}
