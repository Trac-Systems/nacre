#[allow(
    dead_code,
    reason = "This target runs the current reviewed publication path"
)]
#[path = "../src/catalog/build.rs"]
mod build;
#[allow(dead_code, reason = "Other targets exercise the standalone importer")]
#[path = "../src/catalog.rs"]
mod catalog;
#[path = "support/pilot_catalog.rs"]
mod fixture;
#[allow(
    dead_code,
    reason = "Historical approval replay has its own integration target"
)]
#[path = "../src/catalog/inventory.rs"]
mod inventory;
#[path = "../src/catalog/prefixes.rs"]
mod prefixes;
#[path = "../src/catalog/report.rs"]
mod report;
#[path = "pilot_search/scratch.rs"]
mod scratch;

use std::io::{self, Write};

use build::{
    BuiltCatalog, CatalogLimits, CatalogRecord, Preimages, ReviewBudget, ReviewError, ReviewInput,
    SuiteProblem,
};
use fixture::{Fixture, LIMITS, Record, blob, get, label, list, put};
use inventory::{
    Approval, IndependentReview, InventoryBudget, InventoryInput, InventoryLimits, Lineage,
    OriginEvidence, OriginFinding, Predecessor, ReviewAuthority, ReviewRecord,
    prepare_inventory_review,
};
use nacre_codec::{Decode, Encode, Hash, List, VarU64};
use nacre_exam::{
    Body, Entry, Error, ObjectKey, ObjectKind, Pool, Problem, QUOTAS, Shard,
    offline::{
        FamilyBudget, FamilyCandidate, FamilyProvenance, FamilyRecord, InventoryEntry,
        InventoryRole,
    },
};
use nacre_rules::PoolCommitments;
use nacre_text::Tokenizer;
use prefixes::Site;
use report::{AdditionCheck, Observations, Outcome, ReportInput};
use scratch::Scratch;

const REVIEW: InventoryBudget = InventoryBudget {
    reconciliation: InventoryLimits {
        rows: usize::MAX,
        content_bytes: usize::MAX,
        evidence_bytes: usize::MAX,
        retained_bytes: usize::MAX,
    },
    catalog: ReviewBudget {
        preparation: LIMITS,
        family: FamilyBudget {
            index_bytes: usize::MAX,
            pair_bytes: usize::MAX,
            workspace_bytes: usize::MAX,
            work: u64::MAX,
        },
    },
    family_disk_bytes: u64::MAX,
    transcript_bytes: u64::MAX,
};

const SPEC: &str = "# Disposable catalog report definition\n";
const PRIVATE: &[u8] = b"private-approval-fixture-9001";

fn catalog_row(record: &Record) -> CatalogRecord<'_> {
    let kind = record.kind;
    CatalogRecord {
        id: label(record.index + 1),
        role: InventoryRole::Proposed,
        provenance: FamilyProvenance::Cleared,
        project: None,
        sources: &record.sources,
        document: record.document,
        candidate: Some(
            record
                .document
                .map_or(FamilyCandidate::Behavior { kind }, |document| {
                    FamilyCandidate::Loss { kind, document }
                }),
        ),
    }
}

#[test]
fn pilot_catalog_report_rebuild() {
    let path =
        std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("set profile 0 tokenizer directory");
    let tokenizer = Tokenizer::load(&path).expect("validate pinned profile 0 bundle");
    let importer = catalog::Importer::load(path).unwrap();
    let scratch = Scratch::new();
    let fixture = Fixture::new(&tokenizer);
    let rows: Vec<_> = fixture.records.iter().map(catalog_row).collect();
    let mut origins: Vec<_> = rows
        .iter()
        .map(|row| OriginEvidence {
            role: row.role,
            member: row.id,
            finding: OriginFinding::Human,
            record: PRIVATE,
        })
        .collect();
    let audit = label(9_000);
    origins.push(OriginEvidence {
        role: InventoryRole::Audit,
        member: audit,
        finding: OriginFinding::Human,
        record: PRIVATE,
    });
    let form = [(
        rows[0].id,
        build::FrozenForm {
            document: ObjectKey::new(ObjectKind::Document, rows[0].document.unwrap()),
            kind: 0,
        },
    )]
    .into();
    let variants: Vec<_> = rows
        .iter()
        .filter(|row| row.document.is_none())
        .map(|row| {
            [prefixes::Variant {
                id: row.id,
                sources: row.sources,
            }]
        })
        .collect();
    let archives: Vec<_> = fixture
        .records
        .iter()
        .filter_map(|row| row.suite.as_ref())
        .zip(&variants)
        .map(|((problem, evidence), variant)| {
            let wire = problem.encode_to_vec();
            let key = ObjectKey::from_wire(ObjectKind::Problem, &wire);
            let recipe = evidence.recipes(key.id, variant[0]);
            (key, wire, recipe)
        })
        .collect();
    let suites: Vec<_> = archives
        .iter()
        .zip(&variants)
        .map(|((key, wire, recipe), variants)| SuiteProblem {
            review: prefixes::Review {
                problem: *key,
                variants,
                recipes: recipe,
            },
            wire: wire.clone(),
        })
        .collect();
    let input = |rows, origins, suites| InventoryInput {
        catalog: ReviewInput {
            preimages: &fixture.objects,
            catalog: rows,
            other_splits: vec![FamilyRecord {
                entry: InventoryEntry {
                    id: audit,
                    role: InventoryRole::Audit,
                    original: Some(b"Private audit specimen outside the catalog"),
                    rendering: None,
                    tokens: None,
                },
                additional_originals: &[],
                source_tokens: &[],
                provenance: FamilyProvenance::Cleared,
                project: None,
                candidate: None,
            }],
            links: &[],
            forms: Some(build::FormReviews {
                importer: &importer,
                documents: &form,
                approved_generators: &[],
            }),
            suites,
        },
        origins,
    };
    let lineage = Lineage {
        predecessor: Predecessor::First,
        retained_sources: &[],
    };
    let prepared = prepare_inventory_review(
        &input(&rows, &origins, &suites),
        &lineage,
        &tokenizer,
        &mut { REVIEW.reconciliation },
        &mut { REVIEW.catalog.preparation },
    )
    .unwrap();
    let frozen = prepared.manifest();
    let revision = frozen.revision().unwrap();
    let exclusions = frozen.roles[6].unwrap();
    let evidence = IndependentReview {
        operator: ReviewRecord {
            principal: [41; 32],
            revision,
            record: PRIVATE,
        },
        custodian: ReviewRecord {
            principal: [42; 32],
            revision,
            record: b"custodian approved this disposable inventory",
        },
        exclusions,
        residual_relatedness: b"custodian private risk assessment",
    };
    let (operator_reference, custodian_reference) =
        evidence.references(&mut { REVIEW.reconciliation }).unwrap();
    let authority = ReviewAuthority {
        operator: evidence.operator.principal,
        custodian: evidence.custodian.principal,
        operator_reference,
        custodian_reference,
        excluded_roster: exclusions,
        contributors: &[],
        predecessor: None,
    };
    let draws = [
        (label(1), Outcome::Completed),
        (label(2), Outcome::Failed),
        (label(3), Outcome::Discarded),
    ];
    let run = |inventory,
               evidence,
               spec,
               build_limits: &mut CatalogLimits,
               verification: &mut CatalogLimits,
               sink: &mut dyn Write| {
        report::rebuild(
            ReportInput {
                inventory,
                lineage: &lineage,
                approval: Approval {
                    frozen,
                    evidence,
                    authority: &authority,
                },
                observations: Observations {
                    draws: Some(&draws),
                },
                spec,
            },
            &tokenizer,
            &scratch.0,
            REVIEW,
            build_limits,
            verification,
            sink,
        )
    };
    let mut additions = Vec::new();
    let mut build_remaining = LIMITS;
    let mut verification_remaining = LIMITS;
    let (mut first, private_review) = run(
        input(&rows, &origins, &suites),
        &evidence,
        SPEC,
        &mut build_remaining,
        &mut verification_remaining,
        &mut additions,
    )
    .unwrap_or_else(|error| panic!("review and rebuild: {error:?}"));
    let mut reverse_rows: Vec<_> = fixture.records.iter().rev().map(catalog_row).collect();
    let mut reverse_origins = origins.clone();
    reverse_origins.reverse();
    let mut reverse_suites = suites.clone();
    reverse_suites.reverse();
    // Rotate the roster independently of the suite and origin orders.
    reverse_rows.rotate_left(17);
    let mut other_additions = Vec::new();
    let (second, second_review) = run(
        input(&reverse_rows, &reverse_origins, &reverse_suites),
        &evidence,
        SPEC,
        &mut { LIMITS },
        &mut { LIMITS },
        &mut other_additions,
    )
    .unwrap();
    assert_eq!(private_review.history().unwrap().revision(), revision);
    assert_eq!(second_review.history().unwrap().revision(), revision);
    assert_eq!(first.built.commitments, second.built.commitments);
    assert_eq!(first.built.objects, second.built.objects);
    assert_eq!(first.inventory, second.inventory);
    assert_eq!(first.document, second.document);
    assert_eq!(additions, other_additions);

    let clean_document = &first.document;
    assert!(!clean_document.contains(std::str::from_utf8(PRIVATE).unwrap()));
    assert!(!clean_document.contains("custodian private risk assessment"));
    let private_audit = b"Private audit specimen outside the catalog";
    assert!(!clean_document.contains(std::str::from_utf8(private_audit).unwrap()));
    assert!(!first.built.objects.values().any(|bytes| {
        bytes
            .windows(private_audit.len())
            .any(|window| window == private_audit)
    }));
    let report: serde_json::Value = serde_json::from_str(
        clean_document
            .split("```json\n")
            .nth(1)
            .unwrap()
            .strip_suffix("\n```\n")
            .unwrap(),
    )
    .unwrap();
    assert_eq!(report["draw_rows"], 1544);
    assert_eq!(report["families"], 1544);
    assert_eq!(report["exposure"]["observed_draws"], 3);
    assert_eq!(report["exposure"]["failed"], 1);
    assert_eq!(report["exposure"]["discarded"], 1);
    assert!(report["unseen_measurements"].is_null());
    assert_eq!(report["launch_work_per_model"], 131_437_182_843_904u64);
    assert_eq!(report["planning"]["families_target"], 154_400);
    assert_eq!(report["planning"]["shards_at_100x_quota"], 162);
    assert_eq!(
        report["planning"]["example_minimum_loss_id_bytes"],
        360_478_720
    );
    assert_eq!(report["planning"]["catalog_bytes_target"], 4_294_967_296u64);
    assert_eq!(report["planning"]["full_context_audit_ready"], false);
    assert_eq!(
        report["planning"]["catalog_within_launch_staging_allowances"],
        true
    );
    for (kind, quota) in QUOTAS.into_iter().enumerate() {
        let coverage = &report["coverage"][kind];
        assert_eq!(coverage["families"], quota);
        assert_eq!(coverage["draw_quota"], quota);
        assert_eq!(coverage["fresh_families"], quota);
        assert_eq!(coverage["loss_windows"], if kind < 7 { quota } else { 0 });
        assert_eq!(coverage["suite_variants"], if kind < 7 { 0 } else { quota });
        assert_eq!(coverage["meets_100x_quota"], false);
    }

    check_inventory(&first, &additions, &report, &tokenizer);
    check_bounds();
    check_document_and_observations(
        &first,
        clean_document.len(),
        verification_remaining.output_bytes,
    );
    check_corrupt_inventory(&mut first.built);

    let different_evidence = IndependentReview {
        residual_relatedness: b"changed risk assessment",
        operator: ReviewRecord {
            ..evidence.operator
        },
        custodian: ReviewRecord {
            ..evidence.custodian
        },
        exclusions,
    };
    let mut unwritten = Vec::new();
    assert!(matches!(
        run(
            input(&rows, &origins, &suites),
            &different_evidence,
            SPEC,
            &mut { LIMITS },
            &mut { LIMITS },
            &mut unwritten
        ),
        Err(ReviewError::InvalidRecord(Error::Invalid(
            "inventory review references differ"
        )))
    ));
    assert!(unwritten.is_empty());

    let mut impossible = suites.clone();
    let last = impossible.last_mut().unwrap();
    let mut problem = Problem::decode_exact(&last.wire).unwrap();
    let Body::Guard(guard) = &mut problem.body else {
        unreachable!()
    };
    guard.minimum = 2;
    assert!(prefixes::stage_one(&tokenizer, &problem).is_err());
    last.wire = problem.encode_to_vec();
    last.review.problem = ObjectKey::from_wire(ObjectKind::Problem, &last.wire);
    let mut changed_recipe = last.review.recipes.to_vec();
    changed_recipe[2..34].copy_from_slice(&last.review.problem.id);
    last.review.recipes = &changed_recipe;
    let rejected = prepare_inventory_review(
        &input(&rows, &origins, &impossible),
        &lineage,
        &tokenizer,
        &mut { REVIEW.reconciliation },
        &mut { REVIEW.catalog.preparation },
    );
    assert!(
        matches!(
            rejected,
            Err(ReviewError::InvalidSuite(prefixes::Failure {
                site: Some(Site::Exact(0)),
                cause: Error::Invalid("suite reference minimum")
            }))
        ),
        "last witness refusal: {:?}",
        rejected.err()
    );

    for flush in [false, true] {
        let mut sink = FailingSink {
            bytes: 0,
            flush,
            reached_flush: false,
        };
        let result = run(
            input(&rows, &origins, &suites),
            &evidence,
            SPEC,
            &mut { LIMITS },
            &mut { LIMITS },
            &mut sink,
        );
        assert!(
            matches!(result, Err(ReviewError::Incomplete(ref error)) if error.to_string() == "test sink failure")
        );
        assert_eq!(sink.reached_flush, flush);
        assert_eq!(
            sink.bytes,
            if flush {
                additions.len()
            } else {
                additions.len() - 1
            }
        );
    }

    let reviewed = inventory::review_inventory(
        input(&rows, &origins, &suites),
        &lineage,
        Approval {
            frozen,
            evidence: &evidence,
            authority: &authority,
        },
        &tokenizer,
        REVIEW,
        &scratch.0,
    )
    .unwrap();
    check_build_budgets(reviewed.catalog(), &suites, build_remaining, &second.built);
    let output_demand = LIMITS.output_bytes - verification_remaining.output_bytes;
    for available in [output_demand - 1, output_demand, output_demand + 1] {
        let mut streamed = Vec::new();
        let result = run(
            input(&rows, &origins, &suites),
            &evidence,
            SPEC,
            &mut { LIMITS },
            &mut CatalogLimits {
                output_bytes: available,
                ..LIMITS
            },
            &mut streamed,
        );
        if available < output_demand {
            assert!(matches!(result, Err(ReviewError::Incomplete(_))));
            assert!(streamed.is_empty());
        } else {
            assert_eq!(result.unwrap().0.document, second.document);
            assert_eq!(streamed, additions);
        }
    }

    println!(
        "Disposable catalog: {} typed objects, {} parts, {} bytes, {} families, {} shards",
        report["typed_objects"],
        report["content_parts"],
        report["encoded_catalog_bytes"],
        report["families"],
        report["shards"]
    );
}

fn check_inventory(
    result: &report::ReportedCatalog,
    additions: &[u8],
    summary: &serde_json::Value,
    tokenizer: &Tokenizer,
) {
    let checked = report::inspect(&result.built, &mut { LIMITS }).unwrap();
    let mut read = |key, _max| Ok(result.built.objects.get(&key).cloned());
    let staged = nacre_exam::Catalog::stage(
        nacre_exam::CatalogPins {
            pool: result.built.commitments.pool(),
            suites: result.built.commitments.guards(),
            tokenizer: tokenizer.id(),
        },
        tokenizer,
        &mut read,
    )
    .unwrap();
    let usage = staged.usage();
    assert_eq!(summary["typed_objects"], usage.objects);
    assert_eq!(summary["content_parts"], usage.parts);
    assert_eq!(summary["encoded_catalog_bytes"], usage.bytes);
    assert_eq!(
        summary["pool"],
        blake3::Hash::from_bytes(staged.pins().pool)
            .to_hex()
            .as_str()
    );
    assert_eq!(
        summary["suites"],
        blake3::Hash::from_bytes(staged.pins().suites)
            .to_hex()
            .as_str()
    );
    for kind in 0..QUOTAS.len() as u8 {
        for entry in staged.bucket(kind).unwrap() {
            assert_eq!(
                checked.members[&entry.entry.family],
                nacre_exam::Member {
                    kind,
                    problem: entry.entry.problem
                }
            );
        }
    }
    let directly_measured = fixture::inventory(&result.built.objects);
    assert_eq!(result.inventory, directly_measured);
    assert_eq!(
        directly_measured
            .iter()
            .filter(|item| item.parts > 1)
            .count(),
        1
    );
    assert!(
        directly_measured
            .iter()
            .any(|item| item.bytes == 1_048_581 && item.parts == 2)
    );
    assert_eq!(summary["typed_objects"], directly_measured.len());
    assert_eq!(
        summary["encoded_catalog_bytes"],
        directly_measured.iter().map(|item| item.bytes).sum::<u64>()
    );
    assert_eq!(
        summary["content_parts"],
        directly_measured.iter().map(|item| item.parts).sum::<u64>()
    );
    assert_eq!(summary["genesis_additions"], 1544);
    assert_eq!(additions.len(), 1544 * 67);
    for ((family, member), tuple) in checked.members.iter().zip(additions.as_chunks::<67>().0) {
        assert_eq!(&tuple[..32], family);
        assert_eq!(&tuple[32..35], &[0, 1, member.kind]);
        assert_eq!(&tuple[35..], &member.problem);
    }
    let auditor = || {
        AdditionCheck::new(
            checked.members.iter().map(|(&id, &member)| (id, member)),
            io::sink(),
        )
    };
    let mut missing = auditor();
    missing
        .write_all(&additions[..additions.len() - 67])
        .unwrap();
    assert_eq!(
        missing.finish().unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    let mut extra = auditor();
    extra.write_all(additions).unwrap();
    assert_eq!(
        extra.write_all(&additions[..67]).unwrap_err().to_string(),
        "extra catalog addition"
    );
    let mut wrong = additions.to_vec();
    *wrong.last_mut().unwrap() ^= 1;
    assert_eq!(
        auditor().write_all(&wrong).unwrap_err().to_string(),
        "different catalog addition"
    );
    let mut split = auditor();
    for piece in additions.chunks(19) {
        split.write_all(piece).unwrap();
    }
    split.finish().unwrap();
}

fn envelope(counts: &[u32; 25], loss: usize, suite: usize) -> (Vec<u8>, Vec<u8>) {
    let bucket = |kind: usize, raw: &mut Vec<u8>| {
        (kind as u8).encode(raw);
        counts[kind].encode(raw);
        let shards = counts[kind].div_ceil(1024);
        VarU64(u64::from(shards)).encode(raw);
        for shard in 0..shards {
            label(kind * 2048 + shard as usize).encode(raw);
        }
    };
    let mut suites = 2u16.encode_to_vec();
    VarU64(suite as u64).encode(&mut suites);
    for kind in 7..7 + suite {
        bucket(kind.min(24), &mut suites);
    }
    let mut pool = 2u16.encode_to_vec();
    0u8.encode(&mut pool);
    0u16.encode(&mut pool);
    VarU64(loss as u64).encode(&mut pool);
    for kind in 0..loss {
        bucket(kind, &mut pool);
    }
    ObjectKey::from_wire(ObjectKind::Suites, &suites)
        .id
        .encode(&mut pool);
    (pool, suites)
}

fn check_bounds() {
    check_catalog_bounds();
    check_b22_bounds();
    check_measurements();
}

fn check_catalog_bounds() {
    let check = |counts, loss, suite| {
        let (pool, suites) = envelope(&counts, loss, suite);
        PoolCommitments::from_raw(&pool, &suites).is_ok()
    };
    for (kind, quota) in QUOTAS.into_iter().enumerate() {
        for (count, accepted) in [(quota - 1, false), (quota, true), (quota + 1, true)] {
            let mut counts = QUOTAS;
            // Keep the 1544 total slack while checking this individual quota.
            counts[(kind + 1) % counts.len()] += 5;
            counts[kind] = count;
            assert_eq!(check(counts, 7, 18), accepted, "kind {kind} quota {count}");
        }
    }
    for (delta, accepted) in [(-1, false), (0, true), (1, true)] {
        let mut counts = QUOTAS;
        counts[0] = counts[0].checked_add_signed(delta).unwrap();
        assert_eq!(
            counts.iter().sum::<u32>(),
            1544u32.checked_add_signed(delta).unwrap()
        );
        assert_eq!(check(counts, 7, 18), accepted);
    }
    for (loss, suite, accepted) in [
        (6, 18, false),
        (7, 18, true),
        (8, 18, false),
        (7, 17, false),
        (7, 19, false),
    ] {
        assert_eq!(check(QUOTAS, loss, suite), accepted);
    }
    for (count, accepted) in [(1_048_575, true), (1_048_576, true), (1_048_577, false)] {
        let mut counts = QUOTAS;
        counts[0] = count;
        assert_eq!(check(counts, 7, 18), accepted);
    }
    for (shards, accepted) in [(1023, true), (1024, true), (1025, false)] {
        // Use the canonical last partial shard to keep the valid count in range.
        let mut counts = QUOTAS;
        counts[0] = (shards - 1) * 1024 + 1;
        assert_eq!(check(counts, 7, 18), accepted);
        assert_eq!(
            List::<Hash, 1024>::new(vec![[0; 32]; shards as usize]).is_ok(),
            accepted
        );
    }
    for (total, accepted) in [(4_194_303, true), (4_194_304, true), (4_194_305, false)] {
        let mut counts = QUOTAS;
        counts[..3].fill(1_048_576);
        counts[3] += total - counts.iter().sum::<u32>();
        assert_eq!(check(counts, 7, 18), accepted);
    }
    for (count, shards_expected) in [(1023, 1), (1024, 1), (1025, 2)] {
        let mut objects = Preimages::new();
        let entries = (0..count)
            .rev()
            .map(|index| Entry {
                family: label(index),
                problem: label(index + count),
            })
            .collect();
        let bucket = build::shard_bucket(0, entries, &mut objects, &mut { LIMITS }).unwrap();
        assert_eq!(bucket.shards.as_slice().len(), shards_expected);
        let first = get::<Shard>(&objects, ObjectKind::Shard, bucket.shards.as_slice()[0]);
        assert_eq!(first.entries.as_slice().len(), count.min(1024));
        if count >= 1024 {
            assert_eq!(first.encode_to_vec().len(), 65_541);
        }
        if count == 1025 {
            assert_eq!(
                get::<Shard>(&objects, ObjectKind::Shard, bucket.shards.as_slice()[1])
                    .entries
                    .as_slice()
                    .len(),
                1
            );
        }
    }
    for (kind, max) in [
        (ObjectKind::Shard, 65_541),
        (ObjectKind::Suites, 1_048_576),
        (ObjectKind::Pool, 1_048_576),
    ] {
        for (size, accepted) in [(max - 1, true), (max, true), (max + 1, false)] {
            assert_eq!(
                catalog::forms::checked_wire_len(kind, size).is_ok(),
                accepted
            );
        }
    }
    let (pool, suites) = envelope(&QUOTAS, 7, 18);
    for pool_side in [true, false] {
        for len in [1_048_575, 1_048_576, 1_048_577] {
            let mut pool = pool.clone();
            let mut suites = suites.clone();
            if pool_side {
                pool.resize(len, 0);
            } else {
                suites.resize(len, 0);
                let end = pool.len();
                pool[end - 32..]
                    .copy_from_slice(&ObjectKey::from_wire(ObjectKind::Suites, &suites).id);
            }
            let error = PoolCommitments::from_raw(&pool, &suites).unwrap_err();
            if len > 1_048_576 {
                assert!(matches!(
                    error,
                    nacre_codec::Error::LengthLimit { max: 1_048_576, .. }
                ));
            } else {
                assert!(matches!(
                    error,
                    nacre_codec::Error::InvalidValue("trailing Pool or Suites bytes")
                ));
            }
        }
    }
}

fn check_b22_bounds() {
    use catalog::forms::{blob_wire_len, checked_wire_len, document_wire_len, source_wire_len};
    for (index, max) in [128, 2048, 256, 64, 2048, 4096].into_iter().enumerate() {
        for (length, accepted) in [
            (0, false),
            (1, true),
            (2, true),
            (max - 1, true),
            (max, true),
            (max + 1, false),
        ] {
            let mut fields = [1; 6];
            fields[index] = length;
            assert_eq!(
                source_wire_len(fields).is_ok(),
                accepted,
                "Source field {index}, length {length}"
            );
        }
    }
    for (size, accepted) in [
        (0, false),
        (1, true),
        (2, true),
        (16_777_215, true),
        (16_777_216, true),
        (16_777_217, false),
    ] {
        assert_eq!(blob_wire_len(size).is_ok(), accepted);
    }
    assert_eq!(blob_wire_len(16_777_216).unwrap(), 16_777_222);
    for (kind, max) in [
        (ObjectKind::Blob, 16_777_222),
        (ObjectKind::Source, 16_384),
        (ObjectKind::Document, 16_777_216),
        (ObjectKind::Problem, 1_048_576),
    ] {
        for (size, accepted) in [(max - 1, true), (max, true), (max + 1, false)] {
            assert_eq!(checked_wire_len(kind, size).is_ok(), accepted);
        }
    }
    for (sources, accepted) in [
        (0, false),
        (1, true),
        (2, true),
        (4095, true),
        (4096, true),
        (4097, false),
    ] {
        assert_eq!(document_wire_len(6, sources, 2048).is_ok(), accepted);
    }
    for (kind, minimum) in [(0, 160), (6, 2048)] {
        for (ids, accepted) in [
            (minimum - 1, false),
            (minimum, true),
            (minimum + 1, true),
            (2_097_151, true),
            (2_097_152, true),
            (2_097_153, false),
        ] {
            assert_eq!(document_wire_len(kind, 1, ids).is_ok(), accepted);
        }
    }
    for (id, accepted) in [(154_879, true), (154_880, false), (154_881, false)] {
        assert_eq!(catalog::forms::check_ids(&[id]).is_ok(), accepted);
    }
}

fn check_measurements() {
    for panels in [83, 84, 85, 999, 1000, 1001] {
        for quota in QUOTAS {
            let visits = report::expected_visits(panels, quota, 100 * u64::from(quota)).unwrap();
            assert_eq!(visits.numerator * 100, visits.denominator * panels);
        }
    }
    assert!(report::expected_visits(1, 1, 0).is_err());
    assert_eq!(report::expected_visits(0, 1, 1).unwrap().numerator, 0);
    assert_eq!(
        report::expected_visits(u64::MAX, 1, 1).unwrap().numerator,
        u64::MAX
    );
    assert!(report::expected_visits(u64::MAX, 2, 1).is_err());
    for (families, accepted) in [(59, false), (60, true), (61, true)] {
        for (ids, qualifies) in [(1_048_575, false), (1_048_576, true), (1_048_577, true)] {
            let families = (0..families)
                .filter(|_| report::full_context(6, ids))
                .count() as u64;
            assert_eq!(
                report::require_full_context(families).is_ok(),
                accepted && qualifies
            );
        }
    }
    assert!(!report::full_context(5, 1_048_577));
}

impl Scratch {
    fn file(&self, name: &str) -> std::fs::File {
        std::fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(self.0.join(name))
            .unwrap()
    }
}

struct FailingSink {
    bytes: usize,
    flush: bool,
    reached_flush: bool,
}

impl Write for FailingSink {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let allowance = nacre_exam::DRAW_ROWS * 67 - 1;
        if self.flush {
            self.bytes += data.len();
            return Ok(data.len());
        }
        let count = data.len().min(allowance - self.bytes);
        self.bytes += count;
        if count == 0 {
            Err(io::Error::other("test sink failure"))
        } else {
            Ok(count)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.reached_flush = true;
        Err(io::Error::other("test sink failure"))
    }
}

fn check_document_and_observations(
    result: &report::ReportedCatalog,
    length: usize,
    output_left: usize,
) {
    for (length, accepted) in [
        (0, false),
        (1, true),
        (2, true),
        (1_048_575, true),
        (1_048_576, true),
        (1_048_577, false),
    ] {
        assert_eq!(report::document_length(length).is_ok(), accepted);
    }
    assert_eq!(length, LIMITS.output_bytes - output_left);
    let inspect = || report::inspect(&result.built, &mut { LIMITS }).unwrap();
    let no_observations = || Observations { draws: None };
    let summary = inspect()
        .report(result.built.commitments, no_observations(), &mut { LIMITS })
        .unwrap();
    let one_byte_spec = report::embed("x", &summary, &mut { LIMITS }).unwrap();
    let overhead = one_byte_spec.len() - 1;
    let raw: serde_json::Value = serde_json::from_str(
        one_byte_spec
            .split("```json\n")
            .nth(1)
            .unwrap()
            .strip_suffix("\n```\n")
            .unwrap(),
    )
    .unwrap();
    assert!(raw["exposure"].is_null());
    assert!(raw["coverage"][0]["expected_visits"].is_null());
    assert!(report::embed("", &summary, &mut { LIMITS }).is_err());

    for bytes in [1_048_575, 1_048_576, 1_048_577] {
        let prefix = "x".repeat(bytes - overhead);
        let document = report::embed(&prefix, &summary, &mut { LIMITS });
        if bytes <= 1_048_576 {
            let document = document.unwrap();
            assert_eq!(document.len(), bytes);
            assert!(document.starts_with(&prefix));
            assert!(document.contains("```json\n"));
        } else {
            assert!(matches!(
                document,
                Err(Error::Invalid("report spec document length"))
            ));
        }
    }
    let label = label(52);
    let duplicate = [(label, Outcome::Completed), (label, Outcome::Discarded)];
    let duplicate = inspect().report(
        result.built.commitments,
        Observations {
            draws: Some(&duplicate),
        },
        &mut { LIMITS },
    );
    assert!(matches!(
        duplicate,
        Err(Error::Invalid("report observation order or duplicate draw"))
    ));
}

fn check_corrupt_inventory(built: &mut BuiltCatalog) {
    let save = built.objects.clone();
    let pins = built.commitments;

    blob(&mut built.objects, b"unreachable object");
    assert!(matches!(
        report::inspect(built, &mut { LIMITS }),
        Err(Error::Invalid("report unreachable Blob"))
    ));
    built.objects.clone_from(&save);

    let pool: Pool = get(&built.objects, ObjectKind::Pool, pins.pool());
    let first = &pool.loss.as_slice()[0];
    let shard: Shard = get(
        &built.objects,
        ObjectKind::Shard,
        first.shards.as_slice()[0],
    );
    let row = shard.entries.as_slice()[0];
    let problem: Problem = get(&built.objects, ObjectKind::Problem, row.problem);
    let source = ObjectKey::new(ObjectKind::Source, problem.sources.as_slice()[0]);
    let bytes = built.objects.remove(&source).unwrap();
    built
        .objects
        .insert(ObjectKey::new(ObjectKind::Blob, source.id), bytes);
    assert!(
        matches!(report::inspect(built, &mut { LIMITS }), Err(Error::Missing(key)) if key == source)
    );
    built.objects.clone_from(&save);

    let mut contradictory = problem;
    contradictory.family = label(42);
    let problem = put(&mut built.objects, ObjectKind::Problem, &contradictory);
    let mut entries = shard.entries.into_inner();
    entries[0].problem = problem;
    let shard = put(
        &mut built.objects,
        ObjectKind::Shard,
        &Shard {
            kind: 0,
            entries: list(entries),
        },
    );
    let mut altered = pool.clone();
    let mut buckets = altered.loss.into_inner();
    buckets[0].shards = list(vec![shard]);
    altered.loss = list(buckets);
    repin_pool(built, &altered, pins);
    assert!(matches!(
        report::inspect(built, &mut { LIMITS }),
        Err(Error::Invalid("report Problem kind or family"))
    ));
    built.objects.clone_from(&save);

    let entries = (0..1025)
        .map(|family| Entry {
            family: label(family),
            problem: row.problem,
        })
        .collect();
    let mut bucket = build::shard_bucket(0, entries, &mut built.objects, &mut { LIMITS }).unwrap();
    let mut shards = bucket.shards.into_inner();
    shards.swap(0, 1);
    bucket.shards = list(shards);
    let mut altered = pool.clone();
    let mut buckets = altered.loss.into_inner();
    buckets[0] = bucket;
    altered.loss = list(buckets);
    repin_pool(built, &altered, pins);
    assert!(matches!(
        report::inspect(built, &mut { LIMITS }),
        Err(Error::Invalid("report shard kind or count"))
    ));

    built.objects = save;
    built.commitments = pins;
}

fn repin_pool(built: &mut BuiltCatalog, pool: &Pool, current: PoolCommitments) {
    let id = put(&mut built.objects, ObjectKind::Pool, pool);
    let pool = &built.objects[&ObjectKey::new(ObjectKind::Pool, id)];
    let suites = &built.objects[&ObjectKey::new(ObjectKind::Suites, current.guards())];
    built.commitments = PoolCommitments::from_raw(pool, suites).unwrap();
}

fn check_build_budgets(
    reviewed: &build::ReviewedCatalog<'_>,
    suites: &[SuiteProblem<'_>],
    remaining: CatalogLimits,
    expected: &BuiltCatalog,
) {
    type Field = fn(&mut CatalogLimits) -> &mut usize;
    let fields: [(&str, Field); 6] = [
        ("rows", |budget| &mut budget.rows),
        ("visits", |budget| &mut budget.source_visits),
        ("bytes", |budget| &mut budget.bytes),
        ("tokenization", |budget| &mut budget.tokenization_bytes),
        ("retained", |budget| &mut budget.retained_bytes),
        ("output", |budget| &mut budget.output_bytes),
    ];
    for (name, field) in fields {
        let demand = usize::MAX - *field(&mut { remaining });
        assert!(demand > 1, "measured {name} demand");
        for (available, succeeds) in [(demand - 1, false), (demand, true), (demand + 1, true)] {
            let mut limits = LIMITS;
            *field(&mut limits) = available;
            let built = report::build_reviewed(0, reviewed, suites, &mut limits);
            if succeeds {
                let built = built.unwrap_or_else(|error| panic!("{name} at {available}: {error}"));
                assert_eq!(built.commitments, expected.commitments);
                assert_eq!(built.objects, expected.objects);
            } else {
                assert!(
                    matches!(built, Err(ReviewError::Incomplete(_))),
                    "{name} at {available}"
                );
            }
        }
        println!("Build {name} demand {demand}: refusal, pass, pass");
    }
}
