use std::{path::Path, sync::OnceLock};

use nacre_codec::{List, Network, Reader, VarU64, merkle_root};
use nacre_edit::{AdmissionLocks, EditPayload, Prefix, TrialContext};
use nacre_exam::{Catalog, CatalogPins, Fixture, ObjectKey, ObjectKind, Policy1};
use nacre_rules::{
    capacity::WireLimits,
    outcome::{OutcomeDraw, Registry},
};
use nacre_scorer::allowance::Cancellation;
use nacre_store::PinnedVersion;

use super::super::*;
use crate::{
    BlockVersion, HeaderEnvelope,
    node::{
        body::{BodyBounds, BodyPrefix, Score},
        policy1::{
            causal::CausalReplay,
            columns::{self, ComparisonColumns},
            produce::{self, Produced, Terms},
        },
        scoring::{DrawJobs, Endpoint},
    },
    outcome_settlement::{self, Claim, ComparisonBinding, PairedStatistics, ScoreRow},
};

fn tokenizer() -> &'static Tokenizer {
    static TOKENIZER: OnceLock<Tokenizer> = OnceLock::new();
    TOKENIZER.get_or_init(|| {
        Tokenizer::load(Path::new(
            &std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("pinned tokenizer directory"),
        ))
        .unwrap()
    })
}

fn objects() -> &'static nacre_replay::TraceFile {
    static OBJECTS: OnceLock<nacre_replay::TraceFile> = OnceLock::new();
    OBJECTS.get_or_init(|| {
        nacre_replay::fixture_genesis_objects(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
            .unwrap()
    })
}

struct Case {
    dir: Temp,
    rules: Rules,
    jobs: DrawJobs<Fixture>,
    pins: Vec<PinnedVersion>,
    omitted: Option<PinnedVersion>,
    speculative: Option<PinnedVersion>,
    header: BlockHeader,
    rows: Vec<u8>,
    positions: u128,
    work: u128,
}

fn install(store: &Store, manifest: &Manifest, mut release: Release) -> PinnedVersion {
    release.point.model = store.put_manifest(manifest).unwrap();
    store.pin(&release, |_| Ok(())).unwrap()
}

fn append_edit(
    prefix: &mut Prefix,
    anchor: &PinnedVersion,
    edit: &EditPayload,
    locks: &mut AdmissionLocks,
    rules: &Rules,
    quality: i64,
) -> PinnedVersion {
    let context = prefix.context();
    let declaration = edit
        .declaration(anchor.release().point.height, &rules.limits)
        .unwrap()
        .check(anchor, context, &rules.limits)
        .unwrap();
    let admitted = locks.admit(declaration).unwrap().unwrap();
    let candidate = prefix.apply(&admitted, edit).unwrap();
    for (&id, bytes) in candidate.fields() {
        assert_eq!(anchor.store().put_field(bytes).unwrap(), id);
    }
    let pin = install(anchor.store(), candidate.manifest(), *anchor.release());
    prefix.accept(candidate, quality).unwrap();
    pin
}

impl Case {
    fn new(name: &str, funded: bool) -> Self {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../reference/traces-node/landings")
            .join(name);
        let load = |name| std::fs::read(path.join(name)).unwrap();
        let body = load("landing.body");
        let fixture: serde_json::Value = serde_json::from_slice(&load("expected.json")).unwrap();
        let mut rules = Rules::new(&ParameterTable::private_tiny()).unwrap();
        let wire = WireLimits {
            body: 4 << 20,
            payload: 1 << 30,
            block: 2 << 30,
        };
        let header = HeaderEnvelope::decode_bounded(&load("landing.header"), &rules.order).unwrap();
        assert_eq!(header.version(), BlockVersion::Active);
        let header = header.fields().clone();
        let pairs = if funded { 2 } else { 1 };
        rules.limits.edits = u128::from(pairs);
        let (prefix, items, _) = BodyPrefix::read(
            &body,
            &header,
            &rules,
            &BTreeMap::new(),
            &BodyBounds {
                live: wire,
                landing: Some(wire),
                max_edits: pairs,
                migration: false,
            },
            BlockVersion::Active,
        )
        .unwrap();
        let improvement = prefix.improvement.unwrap();
        let trial = improvement.trial;
        let edits: Vec<_> = improvement
            .edits
            .iter()
            .map(|edit| {
                let id: String = edit
                    .opening
                    .payload
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                let raw = std::fs::read(path.join(format!("payloads/{id}.nbe"))).unwrap();
                assert_eq!(h(HashContext::EditPayload, &raw), edit.opening.payload);
                EditPayload::decode(&raw, &rules.limits).unwrap()
            })
            .collect();

        let registry = Registry::new(
            Registry::launch()
                .families()
                .iter()
                .map(|&entry| nacre_rules::outcome::Family {
                    enabled: entry.id == 0,
                    ..entry
                })
                .collect(),
        )
        .unwrap();
        let advertised = OutcomeDraw::decode_exact(&load("draw.nbe"), &registry).unwrap();
        assert_eq!(advertised.hash(), improvement.draw);
        let genesis = nacre_rules::Genesis::decode_exact(
            objects().get("Genesis", &objects().tip()).unwrap().wire(),
        )
        .unwrap();
        let stored_pool = objects().get("Pool", &genesis.pool).unwrap().wire();
        let mut pool = [&[3, 0, 0, 1, 0], &stored_pool[5..]].concat();
        pool.extend(registry.encode_extension().unwrap());
        let pool_key = ObjectKey::from_wire(ObjectKind::Pool, &pool);
        let mut source = |key: ObjectKey, max| {
            let raw = if key == pool_key {
                Some(pool.as_slice())
            } else {
                objects()
                    .get(key.kind.name(), &key.id)
                    .map(|row| row.wire())
            };
            assert!(raw.is_none_or(|raw| raw.len() <= max));
            Ok(raw.map(<[u8]>::to_vec))
        };
        let catalog = Catalog::stage_fixture_with_policy(
            CatalogPins {
                pool: pool_key.id,
                suites: genesis.guards,
                tokenizer: genesis.tokenizer,
            },
            Network::from_id(header.network).unwrap(),
            genesis.zero_model,
            &mut source,
            Some(Policy1::new(Arc::new(registry), Arc::default())),
        )
        .unwrap();
        let mut exams = ExamHistory::new(catalog);
        let view = exams
            .record_view(
                ExamTrial {
                    anchor: trial.anchor,
                    start: trial.start,
                    trial: trial.trial,
                    draw_height: trial.draw_height,
                },
                &[],
                |_| panic!("empty View must not fetch an opening"),
            )
            .unwrap();
        let draw = view.draw_with_plan(trial.seed, &advertised.plan).unwrap();
        assert_eq!(draw.encode_to_vec(), advertised.encode_to_vec());
        let jobs = DrawJobs::load(view, draw, &mut source).unwrap();

        let dir = Temp::new();
        crate::node::archive::private_dir(&dir.0).unwrap();
        let store = Store::open(dir.0.join("models")).unwrap();
        let zero = Manifest::genesis(nacre_model::Profile::NacreTiny).unwrap();
        assert_eq!(
            zero.model_hash(),
            parse_hash(fixture["ancestor_model"].as_str().unwrap()).unwrap()
        );
        let anchor = install(
            &store,
            &zero,
            Release {
                network: Network::from_id(header.network).unwrap(),
                fork: header.fork,
                block_id: trial.anchor,
                point: Point {
                    height: trial.start - 1,
                    model: zero.model_hash(),
                },
            },
        );
        let mut parent_release = *anchor.release();
        parent_release.block_id = header.parent;
        parent_release.point.height = header.height - 1;
        let parent = store.pin(&parent_release, |_| Ok(())).unwrap();
        let context = TrialContext {
            anchor: *anchor.release(),
            rules: header.rules,
            start: trial.start,
            trial: trial.trial,
            first_inclusion: header.height,
            last_inclusion: header.height,
        };
        let fresh_prefix = || {
            let prefix = Prefix::from_live_parent(
                &anchor,
                &parent,
                context,
                rules.limits,
                zero.stats().parameters,
                false,
                Vec::new(),
            )
            .unwrap();
            (prefix, AdmissionLocks::new(context, rules.limits).unwrap())
        };
        let (mut model_prefix, mut locks) = fresh_prefix();
        let mut pins = vec![parent.clone()];
        for (edit, accepted) in edits.iter().zip(&improvement.edits) {
            let model = append_edit(
                &mut model_prefix,
                &anchor,
                edit,
                &mut locks,
                &rules,
                accepted.quality,
            );
            assert_eq!(model.manifest().model_hash(), accepted.after);
            pins.push(model);
        }
        let (omitted, speculative) = if funded {
            let (mut prefix, mut locks) = fresh_prefix();
            let survivor = append_edit(&mut prefix, &anchor, &edits[1], &mut locks, &rules, 1);
            // An intervening proposal erases the first edit's patch. The
            // model is viable but loses on the retained first endpoint.
            (Some(survivor), Some(parent))
        } else {
            (None, None)
        };
        Self {
            dir,
            rules,
            jobs,
            pins,
            omitted,
            speculative,
            header,
            rows: items.remaining_bytes().to_vec(),
            positions: model_prefix.usage().charge.positions().unwrap(),
            work: u128::from(fixture["work"].as_u64().unwrap()),
        }
    }

    fn terms<'a>(&'a self, cancellation: &'a Cancellation) -> Terms<'a> {
        Terms {
            rules: &self.rules,
            source: &capacity::Host,
            tokenizer: Some(tokenizer()),
            cancellation,
            scratch: &self.dir.0,
            parent: self.pins[0].manifest().model_hash(),
            minimum: self.pins[0].manifest().stats().parameters,
            demand: self.header.last_target,
            slots: (self.pins.len() - 1) as u64,
            score_budget: self.work,
            positions: self.positions,
            effective: Exponents::default(),
            progress: None,
        }
    }
}

fn compare_serial(
    case: &Case,
    output: &mut Produced,
    observed: &[(u64, outcome_settlement::Statistic)],
) {
    // All item bytes and model histories come from the independent Python
    // serial jobs in the archived landing. Recompute the IDs and Scores 2
    // from those rows, with full preimages and the ordinary Merkle routine.
    let mut raw = Vec::new();
    output.copy_items(&mut raw).unwrap();
    assert_eq!(raw, case.rows);
    assert_eq!(output.len(), raw.len() as u64);
    assert_eq!(output.item_count, case.header.item_count);
    assert_eq!(output.gain, case.header.gain);
    assert_eq!(
        output.minimum,
        case.pins.last().unwrap().manifest().stats().parameters
    );
    assert_eq!(output.work, case.work);
    assert_eq!(output.root, case.header.item_root);

    let stored = columns::stored_selection(case.jobs.draw());
    let schedule = case.jobs.draw().schedule().unwrap();
    let models: Vec<_> = case
        .pins
        .iter()
        .map(|pin| pin.manifest().model_hash())
        .collect();
    let ordinals: Vec<_> = stored.iter().map(|item| item.ordinal).collect();
    let layout =
        crate::node::policy1::row::RowLayout::new(BlockVersion::Active, Some(schedule), &ordinals)
            .unwrap();
    let mut reader = Reader::new(&case.rows);
    assert_eq!(
        VarU64::decode(&mut reader).unwrap().0,
        case.header.item_count
    );
    let mut ids = Vec::new();
    let mut expected = Vec::new();
    let mut endpoints = Vec::new();
    for (i, pair) in models.windows(2).enumerate() {
        let comparison = i as u64 + 1;
        let begin = case.rows.len() - reader.remaining();
        let mut scores = [pair[0], pair[1]].map(|model| {
            let mut raw = 2u16.encode_to_vec();
            output.draw.encode(&mut raw);
            model.encode(&mut raw);
            VarU64(schedule.rows()).encode(&mut raw);
            raw
        });
        let mut projected = Vec::new();
        for position in 0..schedule.rows() {
            let row = layout.read_row(&mut reader, comparison, position).unwrap();
            let mut result = 3u16.encode_to_vec();
            output.draw.encode(&mut result);
            pair[0].encode(&mut result);
            pair[1].encode(&mut result);
            result.extend(row.raw);
            ids.push(h(HashContext::ExamResult, &result));
            for (sink, score) in scores.iter_mut().zip(row.scores) {
                sink.extend(score.raw);
            }
            projected.push(Ok(row.scores.map(|score| ScoreRow {
                value: score.value,
                checks: List::new(score.checks().collect()).unwrap(),
            })));
        }
        let measured = outcome_settlement::paired_statistics(
            ComparisonBinding {
                draw: output.draw,
                before: pair[0],
                after: pair[1],
            },
            schedule,
            &case.rules.order,
            projected.into_iter(),
            |stat| expected.push((comparison, stat)),
        )
        .unwrap();
        let end = case.rows.len() - reader.remaining();
        let mut range = Vec::new();
        output.copy_comparison(i, &mut range).unwrap();
        assert_eq!(range, &case.rows[begin..end]);
        let [before_scores, after_scores] = scores.map(|raw| h(HashContext::ExamScores, &raw));
        endpoints.push([before_scores, after_scores]);
        let produced = &output.comparisons()[i];
        assert_eq!((produced.start, produced.end), (begin as u64, end as u64));
        assert_eq!(
            (produced.before_scores, produced.after_scores),
            (before_scores, after_scores)
        );
        assert_eq!(output.statistics[i], measured);
        assert_eq!(output.claims[i].after, pair[1]);
        assert_eq!(output.claims[i].quality, measured.quality);
        assert_eq!(output.claims[i].credit, 0);
        assert_eq!(output.claims[i].gain as i64, measured.quality);
    }
    assert_eq!(reader.remaining(), 0);
    assert_eq!(merkle_root(&ids), output.root);
    assert_eq!(observed, expected);
    for two in endpoints.windows(2) {
        assert_eq!(two[0][1], two[1][0]);
    }
}

fn serial_pair(case: &Case, models: [&PinnedVersion; 2]) -> (Vec<u8>, Hash) {
    let draw = case.jobs.draw();
    let draw_id = draw.hash();
    let schedule = draw.schedule().unwrap();
    let causal = CausalReplay::new(
        schedule,
        draw.seed(),
        Some(tokenizer()),
        capacity::MemoryAllowance::new(Some(u128::MAX)),
    );
    let endpoints = models.map(|model| Endpoint::load(model.store(), model.manifest()).unwrap());
    let mut raw = VarU64(schedule.rows()).encode_to_vec();
    let mut ids = Vec::new();
    for position in 0..schedule.rows() {
        let stored = draw.items().get(position as usize);
        let (kind, ordinal) = stored.map_or_else(
            || (25, draw.generated_job(position).unwrap().ordinal),
            |item| (item.row.kind, item.ordinal),
        );
        let ends = endpoints.each_ref().map(|endpoint| match stored {
            Some(_) => case.jobs.jobs()[position as usize]
                .run_with_history(endpoint, kind, Some(tokenizer()))
                .unwrap(),
            None => {
                let result = causal.generate(position, ordinal, endpoint).unwrap();
                (
                    Score {
                        value: result.value,
                        checks: List::new(vec![]).unwrap(),
                    },
                    result.ids,
                )
            }
        });
        let start = raw.len();
        1u64.encode(&mut raw);
        position.encode(&mut raw);
        kind.encode(&mut raw);
        ordinal.encode(&mut raw);
        for (score, _) in &ends {
            score.encode(&mut raw);
        }
        if kind >= 17 {
            for (_, history) in ends {
                VarU64(history.len() as u64).encode(&mut raw);
                for id in history {
                    id.encode(&mut raw);
                }
            }
        }
        let mut preimage = 3u16.encode_to_vec();
        draw_id.encode(&mut preimage);
        for model in models {
            model.manifest().model_hash().encode(&mut preimage);
        }
        preimage.extend(&raw[start..]);
        ids.push(h(HashContext::ExamResult, &preimage));
    }
    (raw, merkle_root(&ids))
}

#[test]
fn funded_columns_match_python_and_rebuild_an_omission() {
    let case = Case::new("funded", true);
    let cancellation = Cancellation::default();
    let mut terms = case.terms(&cancellation);
    let [parent, first, _] = case.pins.as_slice() else {
        unreachable!()
    };
    let speculative = case.speculative.as_ref().unwrap();
    let rejected = [parent.clone(), first.clone(), speculative.clone()];
    let mut last_measured = 0;
    assert!(
        produce::produce(&case.jobs, &rejected, &terms, |comparison, _| {
            last_measured = comparison;
        })
        .unwrap()
        .is_none()
    );
    assert_eq!(last_measured, 2);

    // Omit the rejected edit and land the two compatible edits on the same
    // draw. The comparison after the omission uses the retained first model.
    let mut seen = Vec::new();
    let mut output = produce::produce(&case.jobs, &case.pins, &terms, |i, stat| {
        seen.push((i, stat))
    })
    .unwrap()
    .unwrap();
    compare_serial(&case, &mut output, &seen);

    let survivor = case.omitted.as_ref().unwrap();
    terms.slots = 1;
    let reduced = [parent.clone(), survivor.clone()];
    let mut rebuilt = produce::produce(&case.jobs, &reduced, &terms, |_, _| {})
        .unwrap()
        .unwrap();
    let mut items = Vec::new();
    rebuilt.copy_items(&mut items).unwrap();
    assert_eq!(rebuilt.item_count, 1560);
    assert_ne!(rebuilt.root, case.header.item_root);
    assert_ne!(rebuilt.claims[0].after, case.header.model);
    assert_eq!(rebuilt.comparisons()[0].comparison, 1);
    let (serial, root) = serial_pair(&case, [parent, survivor]);
    assert_eq!(items, serial);
    assert_eq!(rebuilt.root, root);
    assert_eq!(rebuilt.comparisons()[0].before, terms.parent);
    assert_eq!(
        rebuilt.comparisons()[0].before_scores,
        output.comparisons()[0].before_scores
    );
    // Another producer's scratch writes cannot disturb a pinned earlier range.
    let mut pinned = Vec::new();
    output.copy_items(&mut pinned).unwrap();
    assert_eq!(pinned, case.rows);
}

#[test]
fn dirty_cancellation_and_budget_preflight_expose_no_item_range() {
    let case = Case::new("funded", true);
    let cancellation = Cancellation::default();
    let mut terms = case.terms(&cancellation);
    struct UnknownDisk;
    impl capacity::Source for UnknownDisk {
        fn disk(&self, _: &Path) -> Option<u128> {
            None
        }
        fn memory(&self) -> Option<u128> {
            Some(u128::MAX)
        }
    }
    terms.source = &UnknownDisk;
    assert!(matches!(
        produce::produce(&case.jobs, &case.pins, &terms, |_, _| panic!(
            "scored without disk headroom"
        )),
        Err(Failure::CapacityPending(_))
    ));
    terms.source = &capacity::Host;
    terms.score_budget -= 1;
    assert!(
        produce::produce(&case.jobs, &case.pins, &terms, |_, _| panic!(
            "scored over-budget prefix"
        ))
        .unwrap()
        .is_none()
    );
    terms.score_budget += 2;
    let mut touched = false;
    let result = produce::produce(&case.jobs, &case.pins, &terms, |comparison, _| {
        assert_eq!(comparison, 1);
        touched = true;
        cancellation.cancel();
    });
    assert!(touched, "the first comparison already wrote rows");
    assert!(matches!(result, Err(Failure::Pending)));
    assert!(std::fs::read_dir(&case.dir.0).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".nacre-item-stage-")
    }));
    let clean = Cancellation::default();
    let terms = case.terms(&clean);
    let mut retry = produce::produce(&case.jobs, &case.pins, &terms, |_, _| {})
        .unwrap()
        .unwrap();
    let mut bytes = Vec::new();
    retry.copy_items(&mut bytes).unwrap();
    assert_eq!(bytes, case.rows);
}

#[test]
fn producer_admits_all_three_prefix_metadata_vectors() {
    let case = Case::new("zero-bond", false);
    let cancellation = Cancellation::default();
    let mut terms = case.terms(&cancellation);
    let host = CapacityFixture {
        disk: Some(0),
        memory: Some(u128::MAX),
    };
    terms.source = &host;
    terms.score_budget = u128::MAX;
    const PAIRS: usize = 8193;
    terms.slots = PAIRS as u64;
    let models = vec![case.pins[0].clone(); PAIRS + 1];
    let report =
        |models: &[PinnedVersion]| match produce::produce(&case.jobs, models, &terms, |_, _| {
            panic!("scored without disk headroom")
        }) {
            Err(Failure::CapacityPending(report)) => report,
            Err(err) => panic!("expected capacity report, got {err:?}"),
            Ok(_) => panic!("expected capacity report"),
        };
    let bytes_per_pair = (size_of::<ComparisonColumns>()
        + size_of::<PairedStatistics>()
        + size_of::<Claim>()) as u128;
    assert_eq!(
        report(&models).additional_memory - report(&models[..2]).additional_memory,
        (PAIRS - 1) as u128 * bytes_per_pair
    );
}

#[test]
fn honest_zero_scale_still_writes_full_wide_rows() {
    let case = Case::new("zero-bond", false);
    assert_eq!(case.jobs.draw().plan().unwrap().scale(), 0);
    assert_eq!(case.header.bond, 0);
    let cancellation = Cancellation::default();
    let mut terms = case.terms(&cancellation);
    assert!(
        produce::produce(&case.jobs, &case.pins[..1], &terms, |_, _| panic!(
            "scored idle landing"
        ))
        .unwrap()
        .is_none()
    );
    let mut seen = Vec::new();
    terms.demand = case.header.gain;
    let mut output = produce::produce(&case.jobs, &case.pins, &terms, |i, stat| {
        seen.push((i, stat))
    })
    .unwrap()
    .unwrap();
    assert_eq!(output.item_count, nacre_exam::DRAW_ROWS as u64);
    assert!(
        seen.iter()
            .all(|(_, stat)| !matches!(stat, outcome_settlement::Statistic::GeneratedBand(_)))
    );
    compare_serial(&case, &mut output, &seen);
    terms.demand += 1;
    assert!(
        produce::produce(&case.jobs, &case.pins, &terms, |_, _| {})
            .unwrap()
            .is_none()
    );
}
