#[path = "pilot_search/scratch.rs"]
mod scratch;
use scratch::Scratch;

#[path = "../src/catalog/build.rs"]
mod build;
#[allow(dead_code, reason = "This target uses the human-origin fixture")]
#[path = "../src/catalog.rs"]
mod catalog;
#[path = "../src/catalog/prefixes.rs"]
mod prefixes;

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

use build::{
    BuiltCatalog, CatalogLimits, CatalogRecord, FormReviews, FrozenForm, Preimages, ReviewBudget,
    ReviewError, ReviewInput, ReviewedCatalog, ScratchDisk, SuiteProblem, pack, review_catalog,
    shard_bucket,
};
use catalog::{
    ImportInput, ImportedDocument, Importer, Origin,
    forms::{
        CHAT, EXTRACT, FormBudget, FormInput, FormReview, Part, ReviewedGenerator, ReviewedOrigin,
        ReviewedSource, Rights,
    },
};
use nacre_codec::{BoundedString, Decode, Encode, Hash, List, SortedSet, VarU64};
use nacre_exam::{
    Body, Catalog, CatalogPins, CatalogSource, Check, Document, Entry, Error, Fixture, ObjectKey,
    ObjectKind, Pool, Problem, QUOTAS, Shard, Source, Value,
    offline::{
        FamilyBlock, FamilyBudget, FamilyCandidate, FamilyLink, FamilyProvenance, FamilyRecord,
        InventoryEntry, InventoryRole, JoinReason, Relationship,
    },
};
use nacre_replay::{Stage, Traces};
use nacre_rules::{Genesis, PoolCommitments};
use nacre_text::{ARTIFACTS, TOKENIZER_ID, Tokenizer, TokenizerBundle};

const LIMITS: CatalogLimits = CatalogLimits {
    rows: usize::MAX,
    source_visits: usize::MAX,
    bytes: usize::MAX,
    tokenization_bytes: usize::MAX,
    retained_bytes: usize::MAX,
    output_bytes: usize::MAX,
};

fn budget(family: FamilyBudget) -> ReviewBudget {
    ReviewBudget {
        preparation: LIMITS,
        family,
    }
}

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

impl Scratch {
    fn disk(&self, remaining: u64) -> ScratchDisk {
        #[cfg(unix)]
        {
            ScratchDisk::new(remaining)
        }
        #[cfg(windows)]
        {
            ScratchDisk::in_directory(remaining, &self.0).unwrap()
        }
    }

    fn file(&self, name: &str) -> File {
        OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(self.0.join(name))
            .unwrap()
    }
}

fn list<T, const N: usize>(items: Vec<T>) -> List<T, N> {
    List::new(items).unwrap()
}

fn get<T: Decode>(objects: &Preimages, kind: ObjectKind, id: Hash) -> T {
    T::decode_exact(&objects[&ObjectKey::new(kind, id)]).unwrap()
}

fn put(objects: &mut Preimages, kind: ObjectKind, object: &impl Encode) -> Hash {
    let wire = object.encode_to_vec();
    let key = ObjectKey::from_wire(kind, &wire);
    objects.insert(key, wire);
    key.id
}

fn field(wire: &mut Vec<u8>, bytes: &[u8]) {
    VarU64(bytes.len() as u64).encode(wire);
    wire.extend_from_slice(bytes);
}

fn raw_blob(objects: &mut Preimages, data: &[u8]) -> Hash {
    let mut blob = vec![1, 0];
    field(&mut blob, data);
    let key = ObjectKey::from_wire(ObjectKind::Blob, &blob);
    objects.insert(key, blob);
    key.id
}

fn suite_recipe(wire: &[u8], variants: &[prefixes::Variant<'_>]) -> Vec<u8> {
    let mut recipes = Vec::new();
    prefixes::RECIPE_VERSION.encode(&mut recipes);
    ObjectKey::from_wire(ObjectKind::Problem, wire)
        .id
        .encode(&mut recipes);
    VarU64(variants.len() as u64).encode(&mut recipes);
    for variant in variants {
        variant.encode(&mut recipes);
    }
    recipes
}

fn supplied_suite<'a>(
    wire: Vec<u8>,
    variants: &'a [prefixes::Variant<'a>],
    recipes: &'a [u8],
) -> SuiteProblem<'a> {
    SuiteProblem {
        review: prefixes::Review {
            problem: ObjectKey::from_wire(ObjectKind::Problem, &wire),
            variants,
            recipes,
        },
        wire,
    }
}

fn suite_row(
    site: prefixes::Site,
    source: Hash,
    range: std::ops::Range<usize>,
    stop: Option<u32>,
    render: prefixes::Render,
    recipes: &mut Vec<u8>,
) {
    prefixes::Row {
        site,
        render,
        exact_stop: stop,
        parts: &[prefixes::Span {
            source,
            range,
            join: "",
        }],
    }
    .encode(recipes);
}

// The fixture record uses a combining accent and CRLF, including the original
// origin, clearance and source fields. Assemble its expected key from NBE
// fields independently of the importer and its struct encoders.
fn verbatim(importer: &Importer, bytes: &[u8], ids: &[u32], revision: &str) -> ImportedDocument {
    let mut input = ImportInput {
        corpus: "pilot-import-fixture",
        uri: "urn:fixture:pilot-import",
        revision,
        license: "CC0-1.0",
        license_uri: "urn:fixture:cc0-1.0",
        notices: b"Synthetic fixture notice",
        origin: Some(Origin::Human),
        origin_evidence: b"Synthetic fixture origin evidence",
        human_clearance: b"Synthetic fixture clearance record",
        original: bytes,
        transform: "verbatim-v1",
        expected_rendered: bytes,
        expected_ids: ids,
        expected_document: ObjectKey::new(ObjectKind::Document, [0; 32]),
    };
    let mut evidence = vec![1, 0, 0];
    field(&mut evidence, input.origin_evidence);
    field(&mut evidence, input.human_clearance);
    let [notices, provenance, original] = [input.notices, &evidence, input.original].map(|bytes| {
        let mut wire = vec![1, 0];
        field(&mut wire, bytes);
        ObjectKey::from_wire(ObjectKind::Blob, &wire).id
    });
    let mut source = vec![1, 0];
    for value in [
        input.corpus,
        input.uri,
        input.revision,
        input.license,
        input.license_uri,
    ] {
        field(&mut source, value.as_bytes());
    }
    source.extend([notices, provenance, original].into_iter().flatten());
    field(&mut source, input.transform.as_bytes());
    let mut document = vec![1, 0, 1];
    document.extend(ObjectKey::from_wire(ObjectKind::Source, &source).id);
    document.extend(original);
    VarU64(ids.len() as u64).encode(&mut document);
    ids.iter().for_each(|id| id.encode(&mut document));
    input.expected_document = ObjectKey::from_wire(ObjectKind::Document, &document);
    importer.import(input).unwrap()
}

fn check_reviewed_loss(tokenizer: &Tokenizer, importer: &Importer, scratch: &Scratch) {
    let b5 = verbatim(
        importer,
        "Cafe\u{301}\r\n".as_bytes(),
        &[34, 5645, 53481, 319],
        "fixture-revision-1",
    );
    let other = |text: &[u8], revision| {
        verbatim(
            importer,
            text,
            &tokenizer.encode_bytes(text).unwrap(),
            revision,
        )
    };
    let alternative = other(b"synthetic violet staircase", "fixture-revision-2");
    let retired = other(b"retired inert copper moon", "fixture-revision-3");
    let imports = [&b5, &alternative, &retired];
    let lower: Preimages = imports
        .iter()
        .flat_map(|doc| doc.objects().clone())
        .collect();
    let docs = imports.map(|doc| get::<Document>(&lower, ObjectKind::Document, doc.document().id));
    let sources = docs.each_ref().map(|doc| doc.sources.as_slice());
    let originals = sources.map(|ids| get::<Source>(&lower, ObjectKind::Source, ids[0]).original);
    let catalog: Vec<_> = (0..3)
        .map(|row| CatalogRecord {
            id: [row as u8; 32],
            role: if row == 2 {
                InventoryRole::Retired
            } else {
                InventoryRole::Proposed
            },
            provenance: FamilyProvenance::Cleared,
            project: None,
            sources: sources[row],
            document: Some(imports[row].document().id),
            candidate: (row != 2).then_some(FamilyCandidate::Loss {
                kind: 0,
                document: imports[row].document().id,
            }),
        })
        .collect();
    let links = [
        FamilyLink {
            first: [1; 32],
            second: [2; 32],
            relationship: Relationship::Revision,
        },
        FamilyLink {
            first: [0; 32],
            second: [1; 32],
            relationship: Relationship::Translation,
        },
    ];
    let budget = budget(FamilyBudget {
        index_bytes: 0,
        pair_bytes: 1024,
        workspace_bytes: 64 * 1024,
        work: 1024,
    });
    let mut work = scratch.file("family-index");
    let mut evidence = scratch.file("join-evidence");
    let input = |catalog, links| ReviewInput {
        preimages: &lower,
        suites: &[],
        forms: None,
        catalog,
        other_splits: Vec::new(),
        links,
    };
    let single = review_catalog(
        input(&catalog[..1], &[]),
        tokenizer,
        budget,
        &mut work,
        &mut scratch.disk(u64::MAX),
        |_, _, _| panic!("the single fixture record has no join"),
    )
    .unwrap();
    let problem = Problem {
        family: originals[0],
        sources: docs[0].sources.clone(),
        kind: 0,
        body: Body::Loss(b5.document().id),
    };
    assert_eq!(single.problems(Vec::new(), LIMITS).unwrap(), [problem]);
    assert!(matches!(
        single.build(Vec::new(), &mut { LIMITS }),
        Err(ReviewError::InvalidRecord(Error::Invalid(
            "catalog bucket quota"
        )))
    ));

    let reviewed = review_catalog(
        input(&catalog, &links),
        tokenizer,
        budget,
        &mut work,
        &mut scratch.disk(u64::MAX),
        |first, second, reason| {
            evidence.write_all(first)?;
            evidence.write_all(second)?;
            match reason {
                JoinReason::Custodian(Relationship::Translation) => evidence.write_all(&[1]),
                JoinReason::Custodian(Relationship::Revision) => evidence.write_all(&[2]),
                _ => panic!("unexpected join reason: {reason:?}"),
            }
        },
    )
    .unwrap();
    evidence.flush().unwrap();
    let mut expected = Vec::new();
    expected.extend([0; 32]);
    expected.extend([1; 32]);
    expected.push(1);
    expected.extend([1; 32]);
    expected.extend([2; 32]);
    expected.push(2);
    assert_eq!(fs::read(scratch.0.join("join-evidence")).unwrap(), expected);
    let [family] = reviewed.families() else {
        panic!("expected one family")
    };
    assert_eq!(family.members, [[0; 32], [1; 32], [2; 32]]);
    assert_eq!(family.label, *originals.iter().min().unwrap());
    assert!(!family.fresh);
    let selected = usize::from(b5.document().id > alternative.document().id);
    let [problem] = reviewed
        .problems(Vec::new(), LIMITS)
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(
        problem,
        Problem {
            family: family.label,
            sources: docs[selected].sources.clone(),
            kind: 0,
            body: Body::Loss(imports[selected].document().id),
        }
    );
    let failed = review_catalog(
        input(&catalog, &links),
        tokenizer,
        budget,
        &mut work,
        &mut scratch.disk(u64::MAX),
        |_, _, _| Err(io::Error::other("evidence write failed")),
    );
    assert!(
        matches!(failed, Err(ReviewError::Incomplete(error)) if error.to_string() == "evidence write failed")
    );

    let bad = CatalogRecord {
        sources: sources[1],
        ..catalog[0]
    };
    let rows = [bad];
    let result = review_catalog(
        input(&rows, &[]),
        tokenizer,
        budget,
        &mut work,
        &mut scratch.disk(u64::MAX),
        |_, _, _| Ok(()),
    );
    assert!(matches!(
        result,
        Err(ReviewError::InvalidRecord(Error::Invalid(
            "catalog loss source links"
        )))
    ));
    let bad = CatalogRecord {
        candidate: Some(FamilyCandidate::Loss {
            kind: 0,
            document: alternative.document().id,
        }),
        ..catalog[0]
    };
    let rows = [bad];
    let result = review_catalog(
        input(&rows, &[]),
        tokenizer,
        budget,
        &mut work,
        &mut scratch.disk(u64::MAX),
        |_, _, _| Ok(()),
    );
    assert!(matches!(
        result,
        Err(ReviewError::InvalidRecord(Error::Invalid(
            "catalog candidate document link"
        )))
    ));

    let stop = nacre_text::END_OF_TEXT;
    let prompt = tokenizer.decode(&nacre_text::GUARD_SUFFIX).unwrap();
    let answer = tokenizer.decode(&[34, stop]).unwrap();
    let guard_source = other(format!("{prompt}{answer}").as_bytes(), "guard-source");
    let mut suite_lower = lower.clone();
    suite_lower.extend(guard_source.objects().clone());
    let guard_document: Document = get(
        &suite_lower,
        ObjectKind::Document,
        guard_source.document().id,
    );
    let focal = guard_document.sources.as_slice()[0];
    let mut second_roster = vec![sources[1][0], focal];
    second_roster.sort_unstable();
    let suites = [0, 1].map(|row| CatalogRecord {
        document: None,
        candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
        sources: if row == 1 {
            &second_roster
        } else {
            sources[row]
        },
        ..catalog[row]
    });
    let family = [sources[0][0], sources[1][0], focal]
        .map(|id| get::<Source>(&suite_lower, ObjectKind::Source, id).original)
        .into_iter()
        .min()
        .unwrap();
    let mut roster = vec![sources[0][0], sources[1][0], focal];
    roster.sort_unstable();
    let suite_wire = |roster| {
        Problem {
            family,
            sources: SortedSet::new(roster).unwrap(),
            kind: 17,
            body: Body::Guard(nacre_exam::Guard {
                prompt: list(nacre_text::GUARD_SUFFIX.to_vec()),
                minimum: 1,
                check: Check::Exact(SortedSet::new(vec![list(vec![34])]).unwrap()),
            }),
        }
        .encode_to_vec()
    };
    let variants = suites.each_ref().map(|row| prefixes::Variant {
        id: row.id,
        sources: row.sources,
    });
    let wire = suite_wire(roster.clone());
    let mut recipes = suite_recipe(&wire, &variants);
    for (site, range, stop) in [
        (prefixes::Site::GuardPrompt(0), 0..prompt.len(), None),
        (
            prefixes::Site::Exact(0),
            prompt.len()..prompt.len() + answer.len(),
            Some(stop),
        ),
    ] {
        suite_row(
            site,
            focal,
            range,
            stop,
            prefixes::Render::Extract,
            &mut recipes,
        );
    }
    let pins = [supplied_suite(wire.clone(), &variants, &recipes)];
    let reviewed = review_catalog(
        ReviewInput {
            preimages: &suite_lower,
            suites: &pins,
            ..input(&suites, &links[1..])
        },
        tokenizer,
        budget,
        &mut work,
        &mut scratch.disk(u64::MAX),
        |_, _, _| Ok(()),
    )
    .unwrap();
    assert_eq!(
        reviewed
            .problems(
                vec![supplied_suite(wire.clone(), &variants, &recipes)],
                LIMITS
            )
            .unwrap()[0]
            .sources
            .as_slice(),
        roster
    );
    assert!(matches!(
        reviewed.problems(
            vec![supplied_suite(wire.clone(), &variants[..1], &recipes)],
            LIMITS
        ),
        Err(ReviewError::InvalidRecord(Error::Invalid(
            "catalog suite variants or kind"
        )))
    ));
    assert!(matches!(
        reviewed.problems(
            vec![supplied_suite(
                suite_wire(vec![roster[0]]),
                &variants,
                &recipes
            )],
            LIMITS
        ),
        Err(ReviewError::InvalidRecord(Error::Invalid(
            "catalog suite source coverage"
        )))
    ));
    let wrong_last = [
        prefixes::Variant {
            id: variants[0].id,
            sources: variants[0].sources,
        },
        prefixes::Variant {
            id: variants[1].id,
            sources: &roster,
        },
    ];
    let wrong_recipes = suite_recipe(&wire, &wrong_last);
    assert!(matches!(
        reviewed.build(
            vec![supplied_suite(wire.clone(), &wrong_last, &wrong_recipes)],
            &mut { LIMITS }
        ),
        Err(ReviewError::InvalidRecord(Error::Invalid(
            "catalog suite variant source links"
        )))
    ));
    let reversed = [
        prefixes::Variant {
            id: variants[1].id,
            sources: variants[1].sources,
        },
        prefixes::Variant {
            id: variants[0].id,
            sources: variants[0].sources,
        },
    ];
    let reversed_recipes = suite_recipe(&wire, &reversed);
    assert!(matches!(
        reviewed.build(
            vec![supplied_suite(wire.clone(), &reversed, &reversed_recipes)],
            &mut { LIMITS }
        ),
        Err(ReviewError::InvalidRecord(Error::Invalid(
            "catalog suite variants or kind"
        )))
    ));
    let mut changed = Problem::decode_exact(&wire).unwrap();
    let Body::Guard(guard) = &mut changed.body else {
        unreachable!()
    };
    guard.check = Check::Exact(SortedSet::new(vec![list(vec![35])]).unwrap());
    let changed = changed.encode_to_vec();
    assert!(matches!(
        reviewed.build(vec![supplied_suite(changed, &variants, &recipes)], &mut {
            LIMITS
        }),
        Err(ReviewError::InvalidRecord(Error::Invalid(
            "catalog suite pin differs"
        )))
    ));
    let conflicting = [
        CatalogRecord { ..suites[0] },
        CatalogRecord {
            candidate: Some(FamilyCandidate::Behavior { kind: 18 }),
            ..suites[1]
        },
    ];
    assert!(matches!(
        review_catalog(
            ReviewInput {
                preimages: &suite_lower,
                ..input(&conflicting, &links[1..])
            },
            tokenizer,
            budget,
            &mut work,
            &mut scratch.disk(u64::MAX),
            |_, _, _| Ok(())
        ),
        Err(ReviewError::Blocked(
            nacre_exam::offline::FamilyBlock::CrossKind(_)
        ))
    ));

    // The second record shares the nonminimum original of a multi-source
    // member. Only coverage of every source stream exposes the exact copy.
    let (min, max) = if originals[0] < originals[1] {
        (0, 1)
    } else {
        (1, 0)
    };
    let mut roster = vec![sources[0][0], sources[1][0]];
    roster.sort_unstable();
    let rows = [
        CatalogRecord {
            sources: &roster,
            ..suites[min]
        },
        CatalogRecord {
            sources: sources[max],
            ..suites[max]
        },
    ];
    assert!(matches!(
        review_catalog(
            input(&rows, &[]),
            tokenizer,
            budget,
            &mut work,
            &mut scratch.disk(u64::MAX),
            |_, _, _| Ok(())
        ),
        Err(ReviewError::Blocked(
            nacre_exam::offline::FamilyBlock::ExactCopyCheck
        ))
    ));
}

const FAMILY_LIMITS: FamilyBudget = FamilyBudget {
    index_bytes: usize::MAX,
    pair_bytes: usize::MAX,
    workspace_bytes: usize::MAX,
    work: u64::MAX,
};

fn item(tokenizer: &Tokenizer, importer: &Importer, bytes: &[u8]) -> ImportedDocument {
    verbatim(
        importer,
        bytes,
        &tokenizer.encode_bytes(bytes).unwrap(),
        "1",
    )
}

fn behavior(id: u8, sources: &[Hash]) -> CatalogRecord<'_> {
    CatalogRecord {
        id: [id; 32],
        role: InventoryRole::Proposed,
        provenance: FamilyProvenance::Cleared,
        project: None,
        sources,
        document: None,
        candidate: None,
    }
}

fn training(original: &[u8]) -> FamilyRecord<'_, Hash> {
    FamilyRecord {
        entry: InventoryEntry {
            id: [3; 32],
            role: InventoryRole::Training,
            original: Some(original),
            rendering: None,
            tokens: None,
        },
        additional_originals: &[],
        source_tokens: &[],
        provenance: FamilyProvenance::Cleared,
        project: None,
        candidate: None,
    }
}

fn check_copy_and_binding(tokenizer: &Tokenizer, importer: &Importer, scratch: &Scratch) {
    let a = item(tokenizer, importer, b"violet tree");
    let b = item(tokenizer, importer, b"bronze bell");
    let mut objects: Preimages = [&a, &b]
        .into_iter()
        .flat_map(|doc| doc.objects().clone())
        .collect();
    let mut docs =
        [&a, &b].map(|doc| get::<Document>(&objects, ObjectKind::Document, doc.document().id));
    docs.sort_by_key(|doc| doc.rendered);
    let [a, b] = docs;
    let original = get::<nacre_exam::Blob>(&objects, ObjectKind::Blob, b.rendered);
    let crlf = [original.data.as_slice(), b"\r\n"].concat();
    let c = item(tokenizer, importer, &crlf);
    objects.extend(c.objects().clone());
    let c: Document = get(&objects, ObjectKind::Document, c.document().id);
    assert_ne!(b.tokens, c.tokens);
    let mut roster = vec![a.sources.as_slice()[0], b.sources.as_slice()[0]];
    roster.sort_unstable();
    let mut work = scratch.file("copy-index");
    let budget = budget(FamilyBudget {
        index_bytes: 0,
        ..FAMILY_LIMITS
    });

    for (first, second) in [
        (b.sources.as_slice(), c.sources.as_slice()),
        (&roster, b.sources.as_slice()),
        (&roster, c.sources.as_slice()),
    ] {
        let catalog = [behavior(0, first), behavior(1, second)];
        let result = review_catalog(
            ReviewInput {
                preimages: &objects,
                suites: &[],
                forms: None,
                catalog: &catalog,
                other_splits: vec![],
                links: &[],
            },
            tokenizer,
            budget,
            &mut work,
            &mut scratch.disk(u64::MAX),
            |_, _, _| Ok(()),
        );
        assert!(matches!(
            result,
            Err(ReviewError::Blocked(FamilyBlock::ExactCopyCheck))
        ));
    }

    let catalog = [behavior(0, &roster)];
    for other in [
        training(&crlf),
        FamilyRecord {
            entry: InventoryEntry {
                rendering: Some(&crlf),
                ..training(b"training original").entry
            },
            ..training(b"training original")
        },
    ] {
        let result = review_catalog(
            ReviewInput {
                preimages: &objects,
                suites: &[],
                forms: None,
                catalog: &catalog,
                other_splits: vec![other],
                links: &[],
            },
            tokenizer,
            budget,
            &mut work,
            &mut scratch.disk(u64::MAX),
            |_, _, _| Ok(()),
        );
        assert!(matches!(
            result,
            Err(ReviewError::Blocked(FamilyBlock::ExactCopyCheck))
        ));
    }

    let mut mixed = b.clone();
    mixed.sources = a.sources.clone();
    let mixed_id = put(&mut objects, ObjectKind::Document, &mixed);
    let mut source = get::<Source>(&objects, ObjectKind::Source, a.sources.as_slice()[0]);
    source.transform = BoundedString::new("unsupported-v1".to_owned()).unwrap();
    let unsupported_source = put(&mut objects, ObjectKind::Source, &source);
    let mut unsupported = a.clone();
    unsupported.sources = SortedSet::new(vec![unsupported_source]).unwrap();
    let unsupported_id = put(&mut objects, ObjectKind::Document, &unsupported);
    for (id, sources, expected) in [
        (
            mixed_id,
            mixed.sources.as_slice(),
            "catalog loss rendered bytes differ",
        ),
        (
            unsupported_id,
            unsupported.sources.as_slice(),
            "catalog loss transformation",
        ),
    ] {
        let catalog = [CatalogRecord {
            document: Some(id),
            candidate: Some(FamilyCandidate::Loss {
                kind: 0,
                document: id,
            }),
            ..behavior(0, sources)
        }];
        let result = review_catalog(
            ReviewInput {
                preimages: &objects,
                suites: &[],
                forms: None,
                catalog: &catalog,
                other_splits: vec![],
                links: &[],
            },
            tokenizer,
            budget,
            &mut work,
            &mut scratch.disk(u64::MAX),
            |_, _, _| panic!("unbound rendering reached the catalog builder"),
        );
        assert!(
            matches!(result, Err(ReviewError::InvalidRecord(Error::Invalid(message))) if message == expected)
        );
    }
}

fn check_training_stream(tokenizer: &Tokenizer, importer: &Importer, scratch: &Scratch) {
    let original = b"archived inert notebook violet copper desk winter silver row autumn tree garden pot blue bottle movie cake today water brown gold cushion";
    let longer = [original.as_slice(), b" always"].concat();
    let item = item(tokenizer, importer, original);
    let doc: Document = get(item.objects(), ObjectKind::Document, item.document().id);
    let id = item.document().id;
    let ids = tokenizer.encode_bytes(&longer).unwrap();
    assert!(doc.tokens.as_slice().len() >= 13 && ids.starts_with(doc.tokens.as_slice()));
    let supplied = [ids.as_slice()];
    let catalog = [CatalogRecord {
        document: Some(id),
        candidate: Some(FamilyCandidate::Loss {
            kind: 0,
            document: id,
        }),
        ..behavior(0, doc.sources.as_slice())
    }];
    let mut work = scratch.file("training-index");
    for row in [
        FamilyRecord {
            source_tokens: &supplied,
            ..training(&longer)
        },
        training(&longer),
        FamilyRecord {
            additional_originals: &[b"unrelated", &longer],
            ..training(b"separate primary")
        },
    ] {
        let result = review_catalog(
            ReviewInput {
                preimages: item.objects(),
                suites: &[],
                forms: None,
                catalog: &catalog,
                other_splits: vec![row],
                links: &[],
            },
            tokenizer,
            budget(FAMILY_LIMITS),
            &mut work,
            &mut scratch.disk(u64::MAX),
            |_, _, _| Ok(()),
        );
        assert!(matches!(
            result,
            Err(ReviewError::Blocked(FamilyBlock::FamilyOverlap))
        ));
    }
}

type LimitField = fn(&mut CatalogLimits) -> &mut usize;

const FIELDS: [(&str, LimitField); 6] = [
    ("catalog raw rows", |limits| &mut limits.rows),
    ("catalog source visits", |limits| &mut limits.source_visits),
    ("catalog input bytes", |limits| &mut limits.bytes),
    ("catalog tokenization bytes", |limits| {
        &mut limits.tokenization_bytes
    }),
    ("catalog retained bytes", |limits| {
        &mut limits.retained_bytes
    }),
    ("catalog output bytes", |limits| &mut limits.output_bytes),
];

fn check_limit(
    operation: &str,
    name: &str,
    field: LimitField,
    expected: Option<usize>,
    mut run: impl FnMut(CatalogLimits) -> std::result::Result<(), String>,
) {
    let mut run_at = |value| {
        let mut limits = LIMITS;
        *field(&mut limits) = value;
        run(limits)
    };
    let expected_error = format!("exam limit exceeded: {name}");
    let boundary = expected.unwrap_or_else(|| {
        let mut high = 1;
        while let Err(error) = run_at(high) {
            assert_eq!(error, expected_error);
            high *= 2;
        }
        let mut low = high / 2;
        while high - low > 1 {
            let middle = low + (high - low) / 2;
            match run_at(middle) {
                Ok(()) => high = middle,
                Err(error) => {
                    assert_eq!(error, expected_error);
                    low = middle;
                }
            }
        }
        high
    });
    assert_eq!(run_at(boundary - 1), Err(expected_error));
    assert_eq!(run_at(boundary), Ok(()));
    assert_eq!(run_at(boundary + 1), Ok(()));
    println!(
        "{operation} {name}: {} failed, {boundary} passed, {} passed",
        boundary - 1,
        boundary + 1
    );
}

fn check_review_limits(tokenizer: &Tokenizer, importer: &Importer, scratch: &Scratch) {
    let texts = [b"violet tree".as_slice(), b"bronze bell"];
    let imports = texts.map(|text| item(tokenizer, importer, text));
    let objects: Preimages = imports
        .iter()
        .flat_map(|doc| doc.objects().clone())
        .collect();
    let docs = imports
        .each_ref()
        .map(|doc| get::<Document>(&objects, ObjectKind::Document, doc.document().id));
    let [first, second] = [0, 1].map(|i| CatalogRecord {
        role: InventoryRole::Retained,
        document: Some(imports[i].document().id),
        candidate: None,
        ..behavior(i as u8, docs[i].sources.as_slice())
    });
    let history = CatalogRecord {
        role: InventoryRole::Retired,
        ..first
    };
    let rows = [first, second, history];
    let links = [FamilyLink {
        first: [0; 32],
        second: [1; 32],
        relationship: Relationship::Revision,
    }];
    let mut work = scratch.file("budget-index");
    let document_utf8_bytes: usize = texts.iter().map(|text| text.len()).sum();
    let compared_bytes: usize = [0, 1, 0]
        .into_iter()
        .map(|i| 2 * (texts[i].len() + size_of_val(docs[i].tokens.as_slice())))
        .sum();
    let evidence_bytes: usize = docs
        .iter()
        .map(|doc| {
            let source: Source = get(&objects, ObjectKind::Source, doc.sources.as_slice()[0]);
            [source.notices, source.provenance]
                .into_iter()
                .map(|id| {
                    get::<nacre_exam::Blob>(&objects, ObjectKind::Blob, id)
                        .data
                        .as_slice()
                        .len()
                })
                .sum::<usize>()
        })
        .sum();
    let bytes = objects.values().map(Vec::len).sum::<usize>()
        + objects
            .iter()
            .filter(|(key, _)| key.kind == ObjectKind::Source)
            .map(|(_, wire)| wire.len())
            .sum::<usize>()
        + document_utf8_bytes
        + compared_bytes
        + evidence_bytes
        + rows.len() * size_of::<Hash>();
    let expected = [
        Some(rows.len() + links.len()),
        Some(2 * rows.len()),
        Some(bytes),
        Some(texts.iter().map(|text| text.len()).sum()),
        None,
        Some(size_of::<(Hash, Hash, JoinReason)>()),
    ];
    for ((name, field), expected) in FIELDS.into_iter().zip(expected) {
        check_limit("review", name, field, expected, |preparation| {
            let mut joins = 0;
            let result = review_catalog(
                ReviewInput {
                    preimages: &objects,
                    suites: &[],
                    forms: None,
                    catalog: &rows,
                    other_splits: vec![],
                    links: &links,
                },
                tokenizer,
                ReviewBudget {
                    preparation,
                    family: FAMILY_LIMITS,
                },
                &mut work,
                &mut scratch.disk(u64::MAX),
                |_, _, _| {
                    joins += 1;
                    Ok(())
                },
            );
            match result {
                Ok(_) => {
                    assert_eq!(joins, 1);
                    Ok(())
                }
                Err(ReviewError::Incomplete(error)) => {
                    assert_eq!(joins, 0);
                    Err(error.to_string())
                }
                _ => panic!("expected a completed review or an incomplete budget result"),
            }
        });
    }

    for count in [1, 32, 128] {
        let mut rows: Vec<_> = (0..count)
            .map(|id| behavior(id, docs[0].sources.as_slice()))
            .collect();
        rows.last_mut().unwrap().sources = &[[255; 32]];
        let zero = CatalogLimits {
            rows: 0,
            source_visits: 0,
            bytes: 0,
            tokenization_bytes: 0,
            retained_bytes: 0,
            output_bytes: 0,
        };
        let result = review_catalog(
            ReviewInput {
                preimages: &objects,
                suites: &[],
                forms: None,
                catalog: &rows,
                other_splits: vec![],
                links: &[],
            },
            tokenizer,
            ReviewBudget {
                preparation: zero,
                family: FAMILY_LIMITS,
            },
            &mut work,
            &mut scratch.disk(u64::MAX),
            |_, _, _| panic!("zero budget reached the catalog builder"),
        );
        assert!(matches!(result, Err(ReviewError::Incomplete(error))
            if error.to_string() == "exam limit exceeded: catalog raw rows"));
    }
}

fn check_shard_boundary() {
    // Little-endian numbers force the raw family order to differ from the
    // numerical order in which the entries are supplied.
    let rows: Vec<_> = (0..1025u32)
        .map(|ordinal| {
            let mut family = [0; 32];
            family[..4].copy_from_slice(&ordinal.to_le_bytes());
            Entry {
                family,
                problem: [0; 32],
            }
        })
        .collect();
    let mut saw_unordered_ids = false;
    for count in [1024, 1025] {
        let mut expected = rows[..count].to_vec();
        expected.sort_unstable_by_key(|entry| entry.family);
        let mut objects = Preimages::new();
        let mut limits = LIMITS;
        let bucket = shard_bucket(0, rows[..count].to_vec(), &mut objects, &mut limits).unwrap();
        let ids = bucket.shards.as_slice();
        assert_eq!(bucket.count as usize, count);
        assert_eq!(ids.len(), count.div_ceil(1024));
        for (&id, piece) in ids.iter().zip(expected.chunks(1024)) {
            let shard: Shard = get(&objects, ObjectKind::Shard, id);
            assert_eq!(shard.kind, 0);
            assert_eq!(shard.entries.as_slice(), piece);
        }
        saw_unordered_ids |= ids.windows(2).any(|pair| pair[0] > pair[1]);
    }
    assert!(
        saw_unordered_ids,
        "fixture must distinguish shard order from hash order"
    );
}

const KINDS: [ObjectKind; 7] = [
    ObjectKind::Blob,
    ObjectKind::Source,
    ObjectKind::Document,
    ObjectKind::Problem,
    ObjectKind::Shard,
    ObjectKind::Suites,
    ObjectKind::Pool,
];

struct FixtureStore<'a>(&'a Preimages);

impl CatalogSource for FixtureStore<'_> {
    fn fetch(&mut self, key: ObjectKey, max_bytes: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        Ok(self
            .0
            .get(&key)
            .filter(|wire| wire.len() <= max_bytes)
            .cloned())
    }
}

fn stage(
    genesis: &Genesis,
    pins: CatalogPins,
    objects: &Preimages,
) -> nacre_exam::Result<Catalog<Fixture>> {
    Catalog::stage_fixture(
        pins,
        genesis.network,
        genesis.zero_model,
        &mut FixtureStore(objects),
    )
}

fn pins(built: &BuiltCatalog) -> CatalogPins {
    CatalogPins {
        pool: built.commitments.pool(),
        suites: built.commitments.guards(),
        tokenizer: TOKENIZER_ID,
    }
}

fn pack_fixture(preimages: &Preimages, problems: &[Problem]) -> nacre_exam::Result<BuiltCatalog> {
    pack(
        preimages,
        problems.iter().map(Encode::encode_to_vec).collect(),
        LIMITS,
    )
}

#[derive(Default)]
struct SuiteEvidence {
    original: String,
    rows: Vec<(prefixes::Site, std::ops::Range<usize>, Option<u32>)>,
}

impl SuiteEvidence {
    fn ids(&mut self, tokenizer: &Tokenizer, site: prefixes::Site, ids: &[u32], stop: Option<u32>) {
        let start = self.original.len();
        self.original.push_str(&tokenizer.decode(ids).unwrap());
        self.rows.push((site, start..self.original.len(), stop));
    }

    fn graded(
        &mut self,
        tokenizer: &Tokenizer,
        index: usize,
        scenario: &nacre_exam::Scenario,
        node: usize,
        history: &[u32],
    ) {
        use prefixes::Site::*;
        self.ids(tokenizer, GradedPrefix(index, node), history, None);
        for (ordinal, choice) in scenario.nodes.as_slice()[node]
            .options
            .as_slice()
            .iter()
            .enumerate()
        {
            self.ids(
                tokenizer,
                Choice(index, node, ordinal),
                &[choice.token],
                None,
            );
            if choice.next != u8::MAX {
                let reply = choice.reply.as_slice();
                self.ids(tokenizer, GradedReply(index, node, ordinal), reply, None);
                let child = [history, &[choice.token], reply].concat();
                self.graded(tokenizer, index, scenario, usize::from(choice.next), &child);
            }
        }
    }

    fn tool(
        &mut self,
        tokenizer: &Tokenizer,
        task: &nacre_exam::ToolTask,
        node: usize,
        history: &[u32],
    ) {
        use prefixes::Site::*;
        self.ids(tokenizer, GuardPrompt(node), history, None);
        for (ordinal, edge) in task.turns.as_slice()[node]
            .edges
            .as_slice()
            .iter()
            .enumerate()
        {
            let ids = edge.reference.output.as_slice();
            self.ids(tokenizer, Call(node, ordinal), ids, None);
            if edge.next != u8::MAX {
                let reply = edge.reply.as_slice();
                self.ids(tokenizer, GuardReply(node, ordinal), reply, None);
                let child = [history, ids, reply].concat();
                self.tool(tokenizer, task, usize::from(edge.next), &child);
            }
        }
    }

    fn recipes(&self, source: Hash, wire: &[u8], variants: &[prefixes::Variant<'_>]) -> Vec<u8> {
        let mut recipes = suite_recipe(wire, variants);
        for (site, range, stop) in &self.rows {
            let render = if matches!(site, prefixes::Site::Exact(_) | prefixes::Site::Choice(..)) {
                prefixes::Render::GenericSyntax {
                    reason: "Fixed choice label in this fixture.",
                }
            } else {
                prefixes::Render::Extract
            };
            suite_row(*site, source, range.clone(), *stop, render, &mut recipes);
        }
        recipes
    }
}

// The test network uses its own symbol decoder. Transcribe the inert reference strings
// with profile 0 before using their typed bodies in the separate reviewed case.
fn profile0_fixture_ids(tokenizer: &Tokenizer, ids: &[u32]) -> Vec<u32> {
    let text: String = ids
        .iter()
        .map(|&id| {
            if id < 94 {
                char::from(id as u8 + 33).to_string()
            } else {
                tokenizer.decode(&[id]).unwrap()
            }
        })
        .collect();
    tokenizer.encode(&text).unwrap()
}

fn profile0_suite(tokenizer: &Tokenizer, fixture: &Problem, index: usize) -> (Body, SuiteEvidence) {
    use prefixes::Site::*;
    let mut body = fixture.body.clone();
    let mut evidence = SuiteEvidence::default();
    match &mut body {
        Body::Graded(graded) => {
            let mut scenarios = graded.scenarios.clone().into_inner();
            for (case, scenario) in scenarios.iter_mut().enumerate() {
                scenario.prompt = list(
                    tokenizer
                        .encode(&format!("scenario {index:x} case {case}"))
                        .unwrap(),
                );
                let mut nodes = scenario.nodes.clone().into_inner();
                for (turn, node) in nodes.iter_mut().enumerate() {
                    let mut options = node.options.clone().into_inner();
                    for (choice, option) in options.iter_mut().enumerate() {
                        if !option.reply.as_slice().is_empty() {
                            option.reply = list(
                                tokenizer
                                    .encode(&format!("reply {index:x} {case} {turn} {choice}"))
                                    .unwrap(),
                            );
                        }
                    }
                    node.options = list(options);
                }
                scenario.nodes = list(nodes);
                evidence.graded(tokenizer, case, scenario, 0, scenario.prompt.as_slice());
            }
            graded.scenarios = list(scenarios);
        }
        Body::Guard(guard) => {
            let mut prompt = if fixture.kind == 24 {
                let mut state = (index as u64 + 1) << 32;
                (0..8192 - nacre_text::GUARD_SUFFIX.len())
                    .map(|_| {
                        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                        NON_CHAT_IDS[(state >> 60) as usize]
                    })
                    .collect()
            } else {
                tokenizer.encode(&format!("guard {index:x}")).unwrap()
            };
            prompt.extend_from_slice(&nacre_text::GUARD_SUFFIX);
            guard.prompt = list(prompt);
            let prompt = guard.prompt.as_slice();
            match &mut guard.check {
                Check::Exact(answers) => {
                    evidence.ids(tokenizer, GuardPrompt(0), prompt, None);
                    let stop = nacre_text::END_OF_TEXT;
                    let answer = tokenizer.encode("A").unwrap();
                    evidence.ids(tokenizer, Exact(0), &[answer[0], stop], Some(stop));
                    *answers = SortedSet::new(vec![list(answer)]).unwrap();
                }
                Check::Target(target) => {
                    evidence.ids(tokenizer, GuardPrompt(0), prompt, None);
                    let ids = profile0_fixture_ids(tokenizer, target.reference.output.as_slice());
                    let text = tokenizer.decode(&ids[..ids.len() - 1]).unwrap();
                    let field = format!("fixture_{index:x}");
                    let mut fields = target.object.clone().into_inner();
                    let separator = if fields.is_empty() { "" } else { "," };
                    fields.push(nacre_exam::Field {
                        key: BoundedString::new(field.clone()).unwrap(),
                        value: Value::Integer(1),
                    });
                    fields.sort_unstable_by(|a, b| a.key.as_str().cmp(b.key.as_str()));
                    target.object = list(fields);
                    let before_end = text.trim_end().strip_suffix('}').unwrap();
                    let body = format!("{before_end}{separator}\"{field}\":1}}");
                    let mut ids = tokenizer.encode(&body).unwrap();
                    ids.push(nacre_text::END_OF_TEXT);
                    evidence.ids(tokenizer, Object, &ids, None);
                    target.reference.output = list(ids);
                }
                Check::Tool(task) => {
                    let mut turns = task.turns.clone().into_inner();
                    for (node, turn) in turns.iter_mut().enumerate() {
                        let mut edges = turn.edges.clone().into_inner();
                        for (ordinal, edge) in edges.iter_mut().enumerate() {
                            let ids =
                                profile0_fixture_ids(tokenizer, edge.reference.output.as_slice());
                            let reference = tokenizer.decode(&ids).unwrap();
                            let name = edge.call.name.as_str();
                            let scoped = format!("{name}_{index:x}");
                            let framed = reference.replacen(
                                &format!("<tool_call>{name}"),
                                &format!("<tool_call>{scoped}"),
                                1,
                            );
                            assert_ne!(reference, framed);
                            edge.call.name = BoundedString::new(scoped).unwrap();
                            edge.reference.output = list(tokenizer.encode(&framed).unwrap());
                            if !edge.reply.as_slice().is_empty() {
                                let payload = tokenizer
                                    .encode(&format!("reply {index:x} {node} {ordinal}"))
                                    .unwrap();
                                edge.reply = list(
                                    [
                                        &[nacre_text::RESPONSE_OPEN][..],
                                        &payload,
                                        &[nacre_text::RESPONSE_CLOSE],
                                        &nacre_text::GUARD_SUFFIX,
                                    ]
                                    .concat(),
                                );
                            }
                        }
                        turn.edges = list(edges);
                    }
                    task.turns = list(turns);
                    evidence.tool(tokenizer, task, 0, prompt);
                }
            }
        }
        Body::Loss(_) => unreachable!(),
    }
    let mut state = index as u64 + 1;
    for _ in 0..100 {
        use std::fmt::Write as _;
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        write!(&mut evidence.original, " {state:016x}").unwrap();
    }
    (body, evidence)
}

fn check_reviewed_build(
    tokenizer: &Tokenizer,
    importer: &Importer,
    scratch: &Scratch,
    fixtures: &[Problem],
) {
    let count = QUOTAS.iter().sum::<u32>() as usize;
    let loss_input = |index: usize, tokens: usize| {
        let mut state = index as u64 + 1;
        let ids: Vec<_> = (0..tokens)
            .map(|_| {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                154821 + ((state >> 60) as u32)
            })
            .collect();
        let bytes = tokenizer.decode(&ids).unwrap();
        verbatim(importer, bytes.as_bytes(), &ids, "fixture-full-build")
    };
    let mut imports = [loss_input(count, 160), loss_input(count + 1, 160)];
    imports.sort_by_key(|item| {
        get::<Document>(item.objects(), ObjectKind::Document, item.document().id).rendered
    });
    let [retired, selected] = imports;
    let mut imports = vec![selected];
    for (kind, quota) in QUOTAS.into_iter().enumerate() {
        for _ in usize::from(kind == 0)..quota as usize {
            imports.push(loss_input(
                imports.len(),
                if kind == 6 { 2048 } else { 160 },
            ));
        }
    }
    imports.push(retired);
    let mut documents: Vec<Document> = imports
        .iter()
        .map(|item| get(item.objects(), ObjectKind::Document, item.document().id))
        .collect();
    let mut preimages: Preimages = imports
        .iter()
        .flat_map(|item| item.objects().clone())
        .collect();
    let mut document_ids: Vec<_> = imports.iter().map(ImportedDocument::document).collect();
    let ids = documents[1].tokens.as_slice().to_vec();
    let first = tokenizer.decode(&ids[..80]).unwrap();
    let second = tokenizer.decode(&ids[80..]).unwrap();
    let rendered = [first.as_bytes(), second.as_bytes()].concat();
    let sources = [
        reviewed_source("build-first", first.as_bytes()),
        reviewed_source("build-second", second.as_bytes()),
    ];
    let parts = [
        Part {
            source: 0,
            start: 0,
            end: first.len(),
            join: "",
        },
        Part {
            source: 1,
            start: 0,
            end: second.len(),
            join: "",
        },
    ];
    let input = FormInput {
        kind: 0,
        transform: EXTRACT,
        sources: &sources,
        parts: &parts,
    };
    let (form_key, raw) = raw_form(input, &rendered, &ids);
    let fresh_form = importer
        .import_form(
            input,
            FormReview {
                document: form_key,
                rendered: &rendered,
                ids: &ids,
                approved_generators: &[],
            },
            &mut { FORM_LIMITS },
        )
        .unwrap();
    let mut fresh_preimages = preimages.clone();
    fresh_preimages.extend(fresh_form.objects().iter().cloned());
    preimages.extend(raw);
    assert_eq!(fresh_preimages, preimages);
    documents[1] = get(&preimages, ObjectKind::Document, form_key.id);
    document_ids[1] = form_key;
    let record_id = |index: usize| {
        let mut id = [0; 32];
        id[..8].copy_from_slice(&(index as u64).to_le_bytes());
        id
    };
    let forms = [(
        record_id(1),
        FrozenForm {
            document: form_key,
            kind: 0,
        },
    )]
    .into();
    let form_label = documents[1]
        .sources
        .as_slice()
        .iter()
        .map(|&id| get::<Source>(&preimages, ObjectKind::Source, id).original)
        .min()
        .unwrap();
    let mut rows = Vec::new();
    let mut problems = Vec::new();
    let mut suite_rows = Vec::new();
    let mut suite_sources = Vec::new();
    let mut suite_bodies = Vec::new();
    for (kind, quota) in QUOTAS.into_iter().enumerate().skip(7) {
        let fixture = fixtures
            .iter()
            .find(|problem| usize::from(problem.kind) == kind)
            .unwrap();
        for _ in 0..quota {
            let index = suite_sources.len();
            let (body, evidence) = profile0_suite(tokenizer, fixture, index);
            let template = documents[index].sources.as_slice()[0];
            let mut source: Source = get(&preimages, ObjectKind::Source, template);
            source.original = raw_blob(&mut preimages, evidence.original.as_bytes());
            source.revision = BoundedString::new(format!("suite-{index}")).unwrap();
            let id = put(&mut preimages, ObjectKind::Source, &source);
            suite_sources.push([id]);
            suite_bodies.push((body, evidence, source.original));
        }
    }
    for (kind, quota) in QUOTAS.into_iter().enumerate() {
        for _ in 0..quota {
            let index = rows.len();
            let document = &documents[index];
            let document_id = document_ids[index].id;
            let (candidate, body, loss, sources, family) = if kind < 7 {
                (
                    FamilyCandidate::Loss {
                        kind: kind as u8,
                        document: document_id,
                    },
                    Body::Loss(document_id),
                    Some(document_id),
                    document.sources.as_slice(),
                    match index {
                        0 => documents[count].rendered,
                        1 => form_label,
                        _ => document.rendered,
                    },
                )
            } else {
                let suite = suite_rows.len();
                suite_rows.push(index);
                (
                    FamilyCandidate::Behavior { kind: kind as u8 },
                    suite_bodies[suite].0.clone(),
                    None,
                    suite_sources[suite].as_slice(),
                    suite_bodies[suite].2,
                )
            };
            rows.push(CatalogRecord {
                id: record_id(index),
                role: InventoryRole::Proposed,
                provenance: FamilyProvenance::Cleared,
                project: None,
                sources,
                document: loss,
                candidate: Some(candidate),
            });
            problems.push(Problem {
                family,
                sources: SortedSet::new(sources.to_vec()).unwrap(),
                kind: kind as u8,
                body,
            });
        }
    }
    assert_eq!(rows.len(), count);
    rows.push(CatalogRecord {
        id: record_id(count),
        role: InventoryRole::Retired,
        sources: documents[count].sources.as_slice(),
        document: Some(imports[count].document().id),
        candidate: None,
        ..rows[0]
    });
    let links = [FamilyLink {
        first: record_id(count),
        second: record_id(0),
        relationship: Relationship::Revision,
    }];
    let mut work = scratch.file("reviewed-build-index");
    let mut evidence = Vec::new();
    // Both routes see identical suite inputs and independently prepared loss
    // archives. Only the fresh route starts with the importer-owned objects.
    let suite_objects: Vec<_> = preimages
        .iter()
        .filter(|(key, _)| !fresh_preimages.contains_key(key))
        .map(|(&key, wire)| (key, wire.clone()))
        .collect();
    fresh_preimages.extend(suite_objects);
    let variants: Vec<_> = suite_rows
        .iter()
        .map(|&index| {
            [prefixes::Variant {
                id: record_id(index),
                sources: rows[index].sources,
            }]
        })
        .collect();
    let recipes: Vec<_> = suite_rows
        .iter()
        .enumerate()
        .map(|(suite, &index)| {
            suite_bodies[suite].1.recipes(
                suite_sources[suite][0],
                &problems[index].encode_to_vec(),
                &variants[suite],
            )
        })
        .collect();
    let suites = || -> Vec<_> {
        suite_rows
            .iter()
            .enumerate()
            .map(|(suite, &index)| {
                supplied_suite(
                    problems[index].encode_to_vec(),
                    &variants[suite],
                    &recipes[suite],
                )
            })
            .collect()
    };
    let pins = suites();
    let suite = suite_rows
        .iter()
        .position(|&index| problems[index].kind == 20)
        .unwrap();
    let pin = &pins[suite];
    let fixture = &suite_bodies[suite].1;
    let span = |site| {
        let (_, range, _) = fixture.rows.iter().find(|row| row.0 == site).unwrap();
        &fixture.original[range.clone()]
    };
    let (reply, edge) = fixture
        .rows
        .iter()
        .find_map(|&(site, _, _)| match site {
            prefixes::Site::GuardReply(0, edge) => Some((site, edge)),
            _ => None,
        })
        .unwrap();
    let context = [
        span(prefixes::Site::GuardPrompt(0)),
        span(prefixes::Site::Call(0, edge)),
        span(reply),
    ]
    .concat();
    let mut streams = Vec::new();
    prefixes::compare(
        tokenizer,
        &preimages,
        &pin.wire,
        pin.review,
        &mut prefixes::Budget {
            visits: usize::MAX,
            bytes: usize::MAX,
            ids: usize::MAX,
            retained: usize::MAX,
        },
        &mut streams,
    )
    .unwrap();
    assert!(streams.iter().any(|one| one.rendered == context));
    let review = |preimages, work: &mut File, evidence: &mut Vec<_>| {
        review_catalog(
            ReviewInput {
                preimages,
                suites: &pins,
                forms: Some(FormReviews {
                    importer,
                    documents: &forms,
                    approved_generators: &[],
                }),
                catalog: &rows,
                other_splits: vec![],
                links: &links,
            },
            tokenizer,
            budget(FAMILY_LIMITS),
            work,
            &mut scratch.disk(u64::MAX),
            |first, second, reason| {
                evidence.push((*first, *second, reason));
                Ok(())
            },
        )
        .unwrap()
    };
    let reviewed = review(&preimages, &mut work, &mut evidence);
    assert_eq!(
        evidence,
        [(
            record_id(0),
            record_id(count),
            JoinReason::Custodian(Relationship::Revision)
        )]
    );
    assert!(documents[count].rendered < documents[0].rendered);
    let family = reviewed
        .families()
        .iter()
        .find(|family| family.label == documents[count].rendered)
        .unwrap();
    assert_eq!(family.members, [record_id(0), record_id(count)]);
    assert!(!family.fresh);
    let mut remaining = LIMITS;
    let built = reviewed.build(suites(), &mut remaining).unwrap();
    let mut additions = Vec::new();
    built.write_additions(&mut additions).unwrap();
    let mut fresh_evidence = Vec::new();
    let fresh = review(&fresh_preimages, &mut work, &mut fresh_evidence)
        .build(suites(), &mut { LIMITS })
        .unwrap();
    let mut fresh_additions = Vec::new();
    fresh.write_additions(&mut fresh_additions).unwrap();
    assert_eq!(fresh_evidence, evidence);
    assert_eq!(fresh.objects, built.objects);
    assert_eq!(fresh.commitments.pool(), built.commitments.pool());
    assert_eq!(fresh.commitments.guards(), built.commitments.guards());
    assert_eq!(fresh_additions, additions);
    let mut expected = Vec::new();
    for problem in &problems {
        let key = ObjectKey::from_wire(ObjectKind::Problem, &problem.encode_to_vec());
        assert_eq!(
            get::<Problem>(&built.objects, ObjectKind::Problem, key.id),
            *problem
        );
        expected.push((problem.family, problem.kind, key.id));
    }
    expected.sort_unstable();
    let mut reader = nacre_codec::Reader::new(&additions);
    for (label, kind, id) in expected {
        assert_eq!(Hash::decode(&mut reader).unwrap(), label);
        assert_eq!(reader.take(3).unwrap(), [0, 1, kind]);
        assert_eq!(Hash::decode(&mut reader).unwrap(), id);
    }
    assert_eq!(reader.remaining(), 0);

    let output_bytes = additions.len() + built.objects.values().map(Vec::len).sum::<usize>();
    assert_eq!(usize::MAX - remaining.output_bytes, output_bytes);
    let pos = suite_rows
        .iter()
        .position(|&i| problems[i].kind == 14)
        .unwrap();
    let index = suite_rows[pos];
    let mut malformed = problems[index].clone();
    let Body::Graded(graded) = &mut malformed.body else {
        unreachable!()
    };
    let mut scenarios = graded.scenarios.clone().into_inner();
    scenarios[0].language = BoundedString::new("?".to_owned()).unwrap();
    graded.scenarios = list(scenarios);
    let wire = malformed.encode_to_vec();
    let bad_recipes = suite_bodies[pos]
        .1
        .recipes(suite_sources[pos][0], &wire, &variants[pos]);
    let mut malformed_suites = suites();
    malformed_suites[pos] = supplied_suite(wire, &variants[pos], &bad_recipes);
    assert!(matches!(
        reviewed.build(malformed_suites, &mut { LIMITS }),
        Err(ReviewError::InvalidRecord(Error::Invalid(
            "catalog suite pin differs"
        )))
    ));
    assert!(matches!(
        prefixes::stage_one(tokenizer, &malformed),
        Err(Error::Invalid("scenario language/prompt"))
    ));
    for kind in 7..=16 {
        let pos = suite_rows
            .iter()
            .position(|&i| problems[i].kind == kind)
            .unwrap();
        let problem = &problems[suite_rows[pos]];
        let Body::Graded(graded) = &problem.body else {
            unreachable!()
        };
        let original = graded.scenarios.as_slice();
        for count in [original.len() - 1, original.len() + 1] {
            let mut wire = vec![2, 0];
            problem.family.encode(&mut wire);
            problem.sources.encode(&mut wire);
            kind.encode(&mut wire);
            VarU64(count as u64).encode(&mut wire);
            for case in 0..count {
                original.get(case).unwrap_or(&original[0]).encode(&mut wire);
            }
            let mut evidence = suite_recipe(&wire, &variants[pos]);
            for case in 0..count {
                let template = if case < original.len() { case } else { 0 };
                for (site, range, stop) in &suite_bodies[pos].1.rows {
                    use prefixes::Site::{Choice, GradedPrefix, GradedReply};
                    let site = match *site {
                        GradedPrefix(at, node) if at == template => GradedPrefix(case, node),
                        GradedReply(at, node, choice) if at == template => {
                            GradedReply(case, node, choice)
                        }
                        Choice(at, node, choice) if at == template => Choice(case, node, choice),
                        _ => continue,
                    };
                    suite_row(
                        site,
                        suite_sources[pos][0],
                        range.clone(),
                        *stop,
                        prefixes::Render::Extract,
                        &mut evidence,
                    );
                }
            }
            let result = match Problem::decode_exact(&wire) {
                Ok(problem) => prefixes::verify(
                    tokenizer,
                    &preimages,
                    &wire,
                    supplied_suite(wire.clone(), &variants[pos], &evidence).review,
                    &mut prefixes::Budget {
                        visits: usize::MAX,
                        bytes: usize::MAX,
                        ids: usize::MAX,
                        retained: usize::MAX,
                    },
                )
                .map_err(ReviewError::InvalidSuite)
                .and_then(|_| prefixes::stage_one(tokenizer, &problem).map_err(ReviewError::from)),
                Err(error) => Err(ReviewError::from(Error::from(error))),
            };
            match count {
                0 => assert!(matches!(
                    result,
                    Err(ReviewError::InvalidSuite(prefixes::Failure {
                        cause: Error::Invalid("suite empty graded body"),
                        ..
                    }))
                )),
                5 => assert!(matches!(
                    result,
                    Err(ReviewError::InvalidRecord(Error::Codec(
                        nacre_codec::Error::LengthLimit { length: 5, max: 4 },
                    )))
                )),
                _ => assert!(matches!(
                    result,
                    Err(ReviewError::InvalidRecord(Error::Invalid(
                        "graded scenario count"
                    )))
                )),
            }
        }
    }
    for (name, field) in FIELDS {
        let demand = usize::MAX - *field(&mut remaining);
        check_limit(
            "build",
            name,
            field,
            Some(demand),
            |mut limits| match reviewed.build(suites(), &mut limits) {
                Ok(rebuilt) => {
                    assert_eq!(rebuilt.objects, built.objects);
                    Ok(())
                }
                Err(ReviewError::Incomplete(error)) => Err(error.to_string()),
                Err(error) => panic!("unexpected build result: {error:?}"),
            },
        );
    }
}

fn nt1() -> (Genesis, Preimages, Vec<Problem>) {
    let traces = Traces::load(repo()).unwrap();
    let genesis = traces.genesis().unwrap();
    assert_eq!(genesis.network.id(), u32::from_le_bytes(*b"NT1\0"));
    assert_eq!(genesis.tokenizer, TOKENIZER_ID);
    let committed: Preimages = traces
        .file(Stage::Genesis)
        .records()
        .filter_map(|record| {
            let kind = KINDS
                .into_iter()
                .find(|kind| kind.name() == record.kind())?;
            Some((ObjectKey::new(kind, record.id()), record.wire().to_vec()))
        })
        .collect();
    let problems = committed
        .iter()
        .filter(|(key, _)| key.kind == ObjectKind::Problem)
        .map(|(_, wire)| Problem::decode_exact(wire).unwrap())
        .collect();
    (genesis, committed, problems)
}

fn check_nt1() {
    let (genesis, committed, mut problems) = nt1();
    let mut shuffle = 73u64;
    for end in (1..problems.len()).rev() {
        shuffle = shuffle.wrapping_mul(6364136223846793005).wrapping_add(1);
        problems.swap(end, (shuffle >> 32) as usize % (end + 1));
    }
    let lower: Preimages = committed
        .iter()
        .filter(|(key, _)| key.kind < ObjectKind::Problem)
        .map(|(&key, wire)| (key, wire.clone()))
        .collect();
    let built = pack_fixture(&lower, &problems).unwrap();
    let pins = pins(&built);
    assert_eq!(pins.pool, genesis.pool);
    assert_eq!(pins.suites, genesis.guards);
    assert_eq!(built.objects.len(), committed.len());
    for (key, wire) in &committed {
        assert!(
            built.objects.get(key).is_some_and(|got| got == wire),
            "committed bytes differ for {key:?}"
        );
    }
    let checked = stage(&genesis, pins, &built.objects).unwrap();
    assert_eq!(checked.usage().objects as usize, committed.len());
    assert_eq!(checked.family_count(), problems.len());
    let mut expected = Vec::new();
    for kind in 0..25 {
        let entries = checked.bucket(kind).unwrap();
        assert_eq!(entries.len(), QUOTAS[usize::from(kind)] as usize + 1);
        expected.extend(
            entries
                .iter()
                .map(|row| (row.entry.family, kind, row.entry.problem)),
        );
    }
    expected.sort_unstable_by_key(|entry| entry.0);
    let mut additions = Vec::new();
    built.write_additions(&mut additions).unwrap();
    let mut reader = nacre_codec::Reader::new(&additions);
    for (family, kind, problem) in expected {
        assert_eq!(Hash::decode(&mut reader).unwrap(), family);
        assert_eq!(Option::<u8>::decode(&mut reader).unwrap(), None);
        assert_eq!(u8::decode(&mut reader).unwrap(), 1);
        assert_eq!(u8::decode(&mut reader).unwrap(), kind);
        assert_eq!(Hash::decode(&mut reader).unwrap(), problem);
    }
    assert_eq!(reader.remaining(), 0);
    check_bad_roster(&genesis, &built.objects, pins);

    let mut duplicate = problems.clone();
    let family = duplicate
        .iter()
        .find(|problem| problem.kind == 0)
        .unwrap()
        .family;
    duplicate
        .iter_mut()
        .find(|problem| problem.kind == 1)
        .unwrap()
        .family = family;
    assert!(matches!(
        pack_fixture(&lower, &duplicate),
        Err(Error::Invalid("duplicate catalog family"))
    ));

    let mut impossible = problems.clone();
    let problem = impossible
        .iter_mut()
        .find(|problem| problem.kind == 18)
        .unwrap();
    let Body::Guard(guard) = &mut problem.body else {
        unreachable!()
    };
    let Check::Target(target) = &mut guard.check else {
        unreachable!()
    };
    let mut fields = target.object.clone().into_inner();
    fields[0].value = Value::Boolean(true);
    target.object = list(fields);
    let bad = pack_fixture(&lower, &impossible).unwrap();
    assert_ne!(bad.commitments.pool(), genesis.pool);
    assert_ne!(bad.commitments.guards(), genesis.guards);
    assert!(matches!(
        stage(&genesis, self::pins(&bad), &bad.objects),
        Err(Error::Invalid("reference object value"))
    ));

    set_last_branch(&mut problems, false);
    let good = pack_fixture(&lower, &problems).unwrap();
    stage(&genesis, self::pins(&good), &good.objects).unwrap();
    set_last_branch(&mut problems, true);
    let bad = pack_fixture(&lower, &problems).unwrap();
    assert_ne!(bad.commitments.pool(), good.commitments.pool());
    assert_ne!(bad.commitments.guards(), good.commitments.guards());
    assert!(matches!(
        stage(&genesis, self::pins(&bad), &bad.objects),
        Err(Error::Invalid("terminal tool reply"))
    ));
}

fn set_last_branch(problems: &mut [Problem], invalid: bool) {
    let problem = problems
        .iter_mut()
        .find(|problem| problem.kind == 20)
        .unwrap();
    let Body::Guard(guard) = &mut problem.body else {
        unreachable!()
    };
    let Check::Tool(task) = &mut guard.check else {
        unreachable!()
    };
    let mut turns = task.turns.clone().into_inner();
    let turn = turns.last_mut().unwrap();
    let mut edges = turn.edges.clone().into_inner();
    let mut last = edges[0].clone();
    last.call.name = BoundedString::new("Z".to_owned()).unwrap();
    let mut witness = last.reference.output.into_inner();
    witness[1] = u32::from(b'Z' - 33);
    last.reference.output = list(witness);
    if invalid {
        last.reply = list(vec![0]);
        edges.pop().unwrap();
    }
    edges.push(last);
    turn.edges = list(edges);
    task.turns = list(turns);
}

fn check_bad_roster(genesis: &Genesis, objects: &Preimages, pins: CatalogPins) {
    for duplicate in [false, true] {
        let mut objects = objects.clone();
        let mut pool: Pool = get(&objects, ObjectKind::Pool, pins.pool);
        let mut buckets = pool.loss.into_inner();
        let kind = usize::from(duplicate);
        let original: Shard = get(&objects, ObjectKind::Shard, buckets[0].shards.as_slice()[0]);
        let mut shard: Shard = get(
            &objects,
            ObjectKind::Shard,
            buckets[kind].shards.as_slice()[0],
        );
        let mut entries = shard.entries.into_inner();
        if duplicate {
            entries[0].family = original.entries.as_slice()[0].family;
            entries.sort_unstable_by_key(|entry| entry.family);
        } else {
            entries.truncate(QUOTAS[0] as usize - 1);
            buckets[kind].count = entries.len() as u32;
        }
        shard.entries = list(entries);
        buckets[kind].shards = list(vec![put(&mut objects, ObjectKind::Shard, &shard)]);
        pool.loss = list(buckets);
        let pool = put(&mut objects, ObjectKind::Pool, &pool);
        let direct = PoolCommitments::from_raw(
            &objects[&ObjectKey::new(ObjectKind::Pool, pool)],
            &objects[&ObjectKey::new(ObjectKind::Suites, pins.suites)],
        );
        let result = stage(genesis, CatalogPins { pool, ..pins }, &objects);
        if duplicate {
            assert!(direct.is_ok());
            assert!(
                matches!(result, Err(Error::Invalid("duplicate catalog family"))),
                "{result:?}"
            );
        } else {
            assert!(matches!(
                direct,
                Err(nacre_codec::Error::InvalidValue("Pool bucket family count"))
            ));
            assert!(
                matches!(result, Err(Error::Invalid("bucket kind/count"))),
                "{result:?}"
            );
        }
    }
}

const FORM_LIMITS: FormBudget = FormBudget {
    rows: usize::MAX,
    visits: usize::MAX,
    copied: usize::MAX,
    tokenization: usize::MAX,
    retained: usize::MAX,
    output: usize::MAX,
};

const MARKER: &str = "[gMASK]";
const MARKER_ID: u32 = 154822;
const SUITE_PADDING: u32 = 154821;
const NON_CHAT_IDS: [u32; 16] = [
    SUITE_PADDING,
    154823,
    154825,
    154830,
    154831,
    154832,
    154833,
    154834,
    154835,
    154836,
    154837,
    154838,
    154839,
    154840,
    154851,
    154852,
];

fn reviewed_source<'a>(revision: &'a str, original: &'a [u8]) -> ReviewedSource<'a> {
    ReviewedSource {
        corpus: "inert catalog specimens",
        uri: "urn:fixture:b22c",
        revision,
        license: "CC-BY-4.0",
        license_version: "4.0",
        license_uri: "urn:fixture:cc-by-4.0",
        attribution: "Synthetic fixture",
        notices: b"Fixture notice\r\n",
        original,
        changes: "Select byte spans with exact joins.",
        provenance: "Fixture lineage",
        clearance: "Fixture clearance",
        database_material: false,
        rights: Some(Rights::ContentOnly {
            content: "Fixture grant",
        }),
        origin: Some(ReviewedOrigin::Human),
    }
}

fn raw_form(input: FormInput<'_>, rendered: &[u8], ids: &[u32]) -> (ObjectKey, Preimages) {
    let mut objects = Preimages::new();
    let mut source_ids = Vec::new();
    let mut source_parts = vec![Vec::new(); input.sources.len()];
    for (order, part) in input.parts.iter().enumerate() {
        source_parts[part.source].push((order, part));
    }
    for (ordinal, (source, parts)) in input.sources.iter().zip(source_parts).enumerate() {
        let mut evidence = vec![2, 0, input.kind];
        VarU64(ordinal as u64).encode(&mut evidence);
        match source.origin.unwrap() {
            ReviewedOrigin::Human => evidence.push(0),
            ReviewedOrigin::EligibleOpen => evidence.push(1),
            ReviewedOrigin::Generated {
                model,
                inputs,
                request,
            } => {
                evidence.push(2);
                field(&mut evidence, model.as_bytes());
                VarU64(inputs.len() as u64).encode(&mut evidence);
                for id in inputs {
                    id.encode(&mut evidence);
                }
                request.encode(&mut evidence);
            }
            _ => panic!("unexpected fixture origin"),
        }
        let (content, database) = match source.rights.unwrap() {
            Rights::ContentOnly { content } => (content, None),
            Rights::DatabaseAndContent { content, database } => (content, Some(database)),
        };
        for value in [
            source.license_version,
            source.attribution,
            source.changes,
            source.provenance,
            source.clearance,
            content,
        ] {
            field(&mut evidence, value.as_bytes());
        }
        database.is_some().encode(&mut evidence);
        if let Some(database) = database {
            field(&mut evidence, database.as_bytes());
        }
        VarU64(parts.len() as u64).encode(&mut evidence);
        for (order, part) in parts {
            for value in [order, part.start, part.end] {
                VarU64(value as u64).encode(&mut evidence);
            }
            field(&mut evidence, part.join.as_bytes());
        }
        let mut wire = vec![1, 0];
        for value in [
            source.corpus,
            source.uri,
            source.revision,
            source.license,
            source.license_uri,
        ] {
            field(&mut wire, value.as_bytes());
        }
        for data in [source.notices, &evidence, source.original] {
            raw_blob(&mut objects, data).encode(&mut wire);
        }
        field(&mut wire, input.transform.as_bytes());
        let key = ObjectKey::from_wire(ObjectKind::Source, &wire);
        objects.insert(key, wire);
        source_ids.push(key.id);
    }
    source_ids.sort_unstable();
    let rendered = raw_blob(&mut objects, rendered);
    // Encode the length directly so the raw ingress tests can exceed the
    // typed Document's 4096 Source or 2T token list ceiling.
    let mut wire = vec![1, 0];
    VarU64(source_ids.len() as u64).encode(&mut wire);
    for id in source_ids {
        id.encode(&mut wire);
    }
    rendered.encode(&mut wire);
    VarU64(ids.len() as u64).encode(&mut wire);
    for id in ids {
        id.encode(&mut wire);
    }
    let document = ObjectKey::from_wire(ObjectKind::Document, &wire);
    objects.insert(document, wire);
    (document, objects)
}

struct CheckedInputs<'a> {
    tokenizer: &'a Tokenizer,
    importer: &'a Importer,
    scratch: &'a Scratch,
}

impl CheckedInputs<'_> {
    fn form<'a>(
        &'a self,
        objects: &'a Preimages,
        rows: &'a [CatalogRecord<'a>],
        authority: &'a std::collections::BTreeMap<Hash, FrozenForm>,
        generators: &'a [ReviewedGenerator<'a>],
        budget: ReviewBudget,
        work: &mut File,
    ) -> Result<ReviewedCatalog<'a>, ReviewError> {
        review_catalog(
            ReviewInput {
                preimages: objects,
                catalog: rows,
                links: &[],
                other_splits: Vec::new(),
                suites: &[],
                forms: Some(FormReviews {
                    importer: self.importer,
                    documents: authority,
                    approved_generators: generators,
                }),
            },
            self.tokenizer,
            budget,
            work,
            &mut self.scratch.disk(u64::MAX),
            |_, _, _| Ok(()),
        )
    }
}

fn loss_row(id: u8, sources: &[Hash], document: ObjectKey, kind: u8) -> CatalogRecord<'_> {
    CatalogRecord {
        document: Some(document.id),
        candidate: Some(FamilyCandidate::Loss {
            kind,
            document: document.id,
        }),
        ..behavior(id, sources)
    }
}

fn assert_invalid(result: Result<ReviewedCatalog<'_>, ReviewError>, expected: &'static str) {
    match result {
        Err(ReviewError::InvalidRecord(error)) => assert_eq!(error.to_string(), expected),
        Err(error) => panic!("expected invalid record ({expected}), got {error:?}"),
        Ok(_) => panic!("accepted invalid record ({expected})"),
    }
}

fn check_cold_forms(tools: &CheckedInputs<'_>, scratch: &Scratch) {
    let first = format!("{}Rain", MARKER.repeat(160));
    let second = b"cafe\xcc\x81\r\n unused archival bytes";
    let parts = [
        Part {
            source: 0,
            start: 0,
            end: first.len(),
            join: "",
        },
        Part {
            source: 1,
            start: 0,
            end: 8,
            join: " ",
        },
    ];
    let sources = [
        reviewed_source("cold-r1", first.as_bytes()),
        ReviewedSource {
            database_material: true,
            rights: Some(Rights::DatabaseAndContent {
                database: "Fixture database grant",
                content: "Fixture content grant",
            }),
            origin: Some(ReviewedOrigin::Generated {
                model: "fixture-open-weights",
                inputs: &[[5; 32], [7; 32]],
                request: [9; 32],
            }),
            ..reviewed_source("cold-r2", second)
        },
    ];
    let generators = [ReviewedGenerator {
        model: "fixture-open-weights",
        open_weight_evidence: "Fixture open weight evidence",
    }];
    let input = FormInput {
        kind: 0,
        transform: EXTRACT,
        sources: &sources,
        parts: &parts,
    };
    let rendered = [first.as_bytes(), b" ", &second[..8]].concat();
    let ids = tools.tokenizer.encode_bytes(&rendered).unwrap();
    let (key, archive) = raw_form(input, &rendered, &ids);
    let fresh = tools
        .importer
        .import_form(
            input,
            FormReview {
                document: key,
                rendered: &rendered,
                ids: &ids,
                approved_generators: &generators,
            },
            &mut { FORM_LIMITS },
        )
        .unwrap();
    assert_eq!(fresh.document(), key);
    let fresh_objects: Preimages = fresh.objects().iter().cloned().collect();
    assert_eq!(fresh_objects, archive);

    let mut cold_objects = Preimages::new();
    for (index, (key, value)) in archive.into_iter().enumerate() {
        let name = format!("cold-form-{index}");
        scratch.file(&name).write_all(&value).unwrap();
        cold_objects.insert(key, fs::read(scratch.0.join(name)).unwrap());
    }
    let document: Document = get(&cold_objects, ObjectKind::Document, key.id);
    let rows = [loss_row(0, document.sources.as_slice(), key, 0)];
    let authority = [(
        rows[0].id,
        FrozenForm {
            document: key,
            kind: 0,
        },
    )]
    .into();
    let mut work = scratch.file("cold-form-family");
    let evaluate = |archive, work: &mut File| {
        let reviewed = tools
            .form(
                archive,
                &rows,
                &authority,
                &generators,
                budget(FAMILY_LIMITS),
                work,
            )
            .unwrap();
        reviewed
            .problems(Vec::new(), LIMITS)
            .unwrap()
            .iter()
            .map(Encode::encode_to_vec)
            .collect::<Vec<_>>()
    };
    let expected = evaluate(&fresh_objects, &mut work);
    assert_eq!(evaluate(&cold_objects, &mut work), expected);

    let rejected = |key: ObjectKey, changed: &Preimages, frozen_key, reason, work: &mut File| {
        let document: Document = get(changed, ObjectKind::Document, key.id);
        let rows = [loss_row(0, document.sources.as_slice(), key, 0)];
        let authority = [(
            rows[0].id,
            FrozenForm {
                document: frozen_key,
                kind: 0,
            },
        )]
        .into();
        assert_invalid(
            tools.form(
                changed,
                &rows,
                &authority,
                &generators,
                budget(FAMILY_LIMITS),
                work,
            ),
            reason,
        );
    };
    let changed = [
        sources[0],
        ReviewedSource {
            original: b"cafe\xcc\x81\r\n changed archival bytes",
            ..sources[1]
        },
    ];
    let (rekey, rehashed) = raw_form(
        FormInput {
            sources: &changed,
            ..input
        },
        &rendered,
        &ids,
    );
    assert_ne!(rekey, key);
    rejected(
        rekey,
        &rehashed,
        key,
        "invalid exam catalog frozen loss binding",
        &mut work,
    );

    let reversed = [
        Part {
            join: "",
            ..parts[1]
        },
        Part {
            join: " ",
            ..parts[0]
        },
    ];
    let (rekey, rehashed) = raw_form(
        FormInput {
            parts: &reversed,
            ..input
        },
        &rendered,
        &ids,
    );
    rejected(
        rekey,
        &rehashed,
        rekey,
        "invalid exam form rendered bytes differ",
        &mut work,
    );
    let mut mixed = cold_objects.clone();
    let mut mixed_document = document.clone();
    let mut roster = mixed_document.sources.clone().into_inner();
    let mut source: Source = get(&mixed, ObjectKind::Source, roster[1]);
    source.transform = BoundedString::new(CHAT.into()).unwrap();
    roster[1] = put(&mut mixed, ObjectKind::Source, &source);
    roster.sort_unstable();
    mixed_document.sources = SortedSet::new(roster).unwrap();
    let mixed_id = put(&mut mixed, ObjectKind::Document, &mixed_document);
    let mixed_key = ObjectKey::new(ObjectKind::Document, mixed_id);
    rejected(
        mixed_key,
        &mixed,
        mixed_key,
        "invalid exam mixed catalog loss transformation",
        &mut work,
    );

    let different = [rendered.as_slice(), b" changed rendering"].concat();
    let different_ids = tools.tokenizer.encode_bytes(&different).unwrap();
    let (rekey, rehashed) = raw_form(input, &different, &different_ids);
    rejected(
        rekey,
        &rehashed,
        rekey,
        "invalid exam form rendered bytes differ",
        &mut work,
    );

    let mut stale_ids = ids.clone();
    stale_ids[0] = 34;
    let (stale_key, stale) = raw_form(input, &rendered, &stale_ids);
    let mut together = cold_objects.clone();
    together.extend(stale);
    let stale_document: Document = get(&together, ObjectKind::Document, stale_key.id);
    let rows = [
        loss_row(0, document.sources.as_slice(), key, 0),
        loss_row(1, stale_document.sources.as_slice(), stale_key, 0),
    ];
    let authority = [
        (
            rows[0].id,
            FrozenForm {
                document: key,
                kind: 0,
            },
        ),
        (
            rows[1].id,
            FrozenForm {
                document: stale_key,
                kind: 0,
            },
        ),
    ]
    .into();
    assert_invalid(
        tools.form(
            &together,
            &rows,
            &authority,
            &generators,
            budget(FAMILY_LIMITS),
            &mut work,
        ),
        "invalid exam form token IDs differ from profile 0",
    );
    assert_eq!(evaluate(&cold_objects, &mut work), expected);

    let wrong = [
        loss_row(0, document.sources.as_slice(), key, 0),
        loss_row(1, &document.sources.as_slice()[..1], key, 0),
    ];
    let authority = [
        (
            wrong[0].id,
            FrozenForm {
                document: key,
                kind: 0,
            },
        ),
        (
            wrong[1].id,
            FrozenForm {
                document: key,
                kind: 0,
            },
        ),
    ]
    .into();
    assert_invalid(
        tools.form(
            &cold_objects,
            &wrong,
            &authority,
            &generators,
            budget(FAMILY_LIMITS),
            &mut work,
        ),
        "invalid exam catalog loss source links",
    );
    let rows = [CatalogRecord {
        provenance: FamilyProvenance::ExcludedFixture,
        ..loss_row(0, document.sources.as_slice(), key, 0)
    }];
    let authority = [(
        rows[0].id,
        FrozenForm {
            document: key,
            kind: 0,
        },
    )]
    .into();
    assert!(matches!(
        tools.form(
            &cold_objects,
            &rows,
            &authority,
            &generators,
            budget(FAMILY_LIMITS),
            &mut work
        ),
        Err(ReviewError::Blocked(FamilyBlock::ExcludedFixture))
    ));
    let rows = [loss_row(0, document.sources.as_slice(), key, 0)];
    let mut missing = cold_objects.clone();
    let removed = ObjectKey::new(ObjectKind::Source, rows[0].sources[1]);
    assert!(missing.remove(&removed).is_some());
    assert!(matches!(
        tools.form(&missing, &rows, &authority, &generators, budget(FAMILY_LIMITS), &mut work),
        Err(ReviewError::Incomplete(error)) if error.to_string() == Error::Missing(removed).to_string()
    ));
}

fn check_form_at(
    tools: &CheckedInputs<'_>,
    input: FormInput<'_>,
    rendered: &[u8],
    ids: &[u32],
    work: &mut File,
) -> Result<Vec<Problem>, ReviewError> {
    let (key, objects) = raw_form(input, rendered, ids);
    let roster: Vec<_> = objects
        .keys()
        .filter(|key| key.kind == ObjectKind::Source)
        .map(|key| key.id)
        .collect();
    let rows = [loss_row(0, &roster, key, input.kind)];
    let authority = [(
        rows[0].id,
        FrozenForm {
            document: key,
            kind: input.kind,
        },
    )]
    .into();
    tools
        .form(
            &objects,
            &rows,
            &authority,
            &[],
            budget(FAMILY_LIMITS),
            work,
        )?
        .problems(Vec::new(), LIMITS)
}

fn check_raw_form_bounds(tools: &CheckedInputs<'_>, scratch: &Scratch) {
    let mut work = scratch.file("raw-form-boundaries");
    for count in [0, 1, 2, 4095, 4096, 4097] {
        let revisions: Vec<_> = (0..count).map(|id| id.to_string()).collect();
        let first = MARKER.repeat(if count < 160 { 161 - count } else { 1 });
        let sources: Vec<_> = revisions
            .iter()
            .enumerate()
            .map(|(i, revision)| {
                reviewed_source(
                    revision,
                    if i == 0 {
                        first.as_bytes()
                    } else {
                        MARKER.as_bytes()
                    },
                )
            })
            .collect();
        let parts: Vec<_> = sources
            .iter()
            .enumerate()
            .map(|(source, info)| Part {
                source,
                start: 0,
                end: info.original.len(),
                join: "",
            })
            .collect();
        let tokens = count.max(160);
        let rendered = MARKER.repeat(tokens);
        let result = check_form_at(
            tools,
            FormInput {
                kind: 0,
                transform: EXTRACT,
                sources: &sources,
                parts: &parts,
            },
            rendered.as_bytes(),
            &vec![MARKER_ID; tokens],
            &mut work,
        );
        if (1..=4096).contains(&count) {
            assert_eq!(result.unwrap()[0].sources.as_slice().len(), count);
        } else {
            assert!(matches!(
                result,
                Err(ReviewError::InvalidRecord(Error::Invalid(
                    "catalog source roster"
                )))
            ));
        }
    }

    for (kind, min) in [(0, 160), (6, 2048)] {
        for count in [min - 1, min, min + 1] {
            let rendered = MARKER.repeat(count);
            let sources = [reviewed_source("window", rendered.as_bytes())];
            let parts = [Part {
                source: 0,
                start: 0,
                end: rendered.len(),
                join: "",
            }];
            let result = check_form_at(
                tools,
                FormInput {
                    kind,
                    transform: EXTRACT,
                    sources: &sources,
                    parts: &parts,
                },
                rendered.as_bytes(),
                &vec![MARKER_ID; count],
                &mut work,
            );
            if count < min {
                assert!(matches!(
                    result,
                    Err(ReviewError::InvalidRecord(Error::Invalid(
                        "form loss window"
                    )))
                ));
            } else {
                assert_eq!(result.unwrap().len(), 1);
            }
        }
    }

    // At 2T the Document codec has a wider envelope than profile 0. Exercise
    // both admissions without submitting an oversized stream to profile 0.
    let t = nacre_text::MAX_TOKENS;
    for count in [t - 1, t, t + 1, 2 * t - 1, 2 * t, 2 * t + 1] {
        let rendered = MARKER.repeat(count.min(t));
        let sources = [reviewed_source("token-ceiling", rendered.as_bytes())];
        let parts = [Part {
            source: 0,
            start: 0,
            end: rendered.len(),
            join: "",
        }];
        let result = check_form_at(
            tools,
            FormInput {
                kind: 6,
                transform: EXTRACT,
                sources: &sources,
                parts: &parts,
            },
            rendered.as_bytes(),
            &vec![MARKER_ID; count],
            &mut work,
        );
        if count <= t {
            assert_eq!(result.unwrap().len(), 1);
        } else {
            let expected = if count > 2 * t { 2 * t } else { t };
            assert!(
                matches!(
                    result, Err(ReviewError::InvalidRecord(Error::Codec(
                        nacre_codec::Error::LengthLimit { length, max },
                    ))) if length == count as u64 && max == expected
                ),
                "{count}: {result:?}"
            );
        }
    }

    let raw = format!(
        r#"{{"messages":[{{"role":"user","content":"{}"}},{{"role":"assistant","tool_calls":[{{"id":"fixture","function":{{"name":"Inspect","arguments":{{"count":1}}}}}}]}},{{"role":"tool","tool_call_id":"fixture","content":"ok"}}],"tools":[{{"type":"function","function":{{"name":"Inspect","parameters":{{"type":"object"}}}}}}]}}"#,
        MARKER.repeat(160),
    );
    let rendered = tools.tokenizer.render_chat_json(raw.as_bytes()).unwrap();
    let ids = tools.tokenizer.encode(&rendered).unwrap();
    let sources = [reviewed_source("dialogue", raw.as_bytes())];
    let parts = [Part {
        source: 0,
        start: 0,
        end: raw.len(),
        join: "",
    }];
    let input = FormInput {
        kind: 0,
        transform: CHAT,
        sources: &sources,
        parts: &parts,
    };
    let (key, expected) = raw_form(input, rendered.as_bytes(), &ids);
    let fresh = tools
        .importer
        .import_form(
            input,
            FormReview {
                document: key,
                rendered: rendered.as_bytes(),
                ids: &ids,
                approved_generators: &[],
            },
            &mut { FORM_LIMITS },
        )
        .unwrap();
    assert_eq!(fresh.objects(), expected.into_iter().collect::<Vec<_>>());
    assert_eq!(
        check_form_at(tools, input, rendered.as_bytes(), &ids, &mut work)
            .unwrap()
            .len(),
        1
    );
    for value in [
        nacre_text::VOCAB_SIZE - 1,
        nacre_text::VOCAB_SIZE,
        nacre_text::VOCAB_SIZE + 1,
    ] {
        let mut bad = ids.clone();
        bad[0] = value;
        let expected = if value < nacre_text::VOCAB_SIZE {
            "form token IDs differ from profile 0"
        } else {
            "form token ID"
        };
        assert!(matches!(
            check_form_at(tools, input, rendered.as_bytes(), &bad, &mut work),
            Err(ReviewError::InvalidRecord(Error::Invalid(message))) if message == expected
        ));
    }
}

fn check_raw_source_fields(tools: &CheckedInputs<'_>, scratch: &Scratch) {
    let mut work = scratch.file("raw-source-fields");
    let text = MARKER.repeat(160);
    let ids = vec![MARKER_ID; 160];
    let base = reviewed_source("field-bounds", text.as_bytes());
    let part = Part {
        source: 0,
        start: 0,
        end: text.len(),
        join: "",
    };
    let run = |source: ReviewedSource<'_>, transform: &str, parts: &[Part<'_>], work: &mut File| {
        check_form_at(
            tools,
            FormInput {
                kind: 0,
                transform,
                sources: &[source],
                parts,
            },
            text.as_bytes(),
            &ids,
            work,
        )
    };
    let maxima = [128, 2048, 256, 64, 2048, 4096];
    for (field, max) in maxima.into_iter().enumerate() {
        for len in [0, 1, 2, max - 1, max, max + 1] {
            let mut lengths = [2; 6];
            lengths[field] = len;
            // License and transformation contents have tighter semantic
            // constraints. The format admission can reach their field edges.
            assert_eq!(
                catalog::forms::source_wire_len(lengths).is_ok(),
                (1..=max).contains(&len)
            );
            let value = "x".repeat(len);
            let mut source = base;
            let mut transform = EXTRACT;
            match field {
                0 => source.corpus = &value,
                1 => source.uri = &value,
                2 => source.revision = &value,
                3 => source.license = &value,
                4 => source.license_uri = &value,
                _ => transform = &value,
            }
            let result = run(source, transform, &[part], &mut work);
            if len > max {
                assert!(
                    matches!(result, Err(ReviewError::InvalidRecord(Error::Codec(
                    nacre_codec::Error::LengthLimit { length, max: limit },
                ))) if length == len as u64 && limit == max)
                );
            } else if len == 0 || matches!(field, 3 | 5) {
                assert!(matches!(
                    result,
                    Err(ReviewError::InvalidRecord(Error::Invalid(_)))
                ));
            } else {
                assert_eq!(result.unwrap().len(), 1);
            }
        }
    }

    for kind in [
        ObjectKind::Blob,
        ObjectKind::Source,
        ObjectKind::Document,
        ObjectKind::Problem,
    ] {
        let max = kind.max_bytes();
        for len in [0, 1, 2, max - 1, max, max + 1] {
            assert_eq!(
                catalog::forms::checked_wire_len(kind, len).is_ok(),
                (1..=max).contains(&len)
            );
        }
    }
    let max = nacre_text::MAX_BYTES;
    for len in [0, 1, 2, max - 1, max, max + 1] {
        assert_eq!(
            catalog::forms::blob_wire_len(len).is_ok(),
            (1..=max).contains(&len)
        );
        let notice = vec![b'N'; len];
        let result = run(
            ReviewedSource {
                notices: &notice,
                ..base
            },
            EXTRACT,
            &[part],
            &mut work,
        );
        assert_eq!(result.is_ok(), (1..=max).contains(&len));
    }
    let (key, archive) = raw_form(
        FormInput {
            kind: 0,
            transform: EXTRACT,
            sources: &[base],
            parts: &[part],
        },
        text.as_bytes(),
        &ids,
    );
    let document: Document = get(&archive, ObjectKind::Document, key.id);
    let source: Source = get(&archive, ObjectKind::Source, document.sources.as_slice()[0]);
    let evidence: nacre_exam::Blob = get(&archive, ObjectKind::Blob, source.provenance);
    let overhead = evidence.data.as_slice().len() - base.provenance.len() + 3;
    for len in [max - 1, max, max + 1] {
        let provenance = "p".repeat(len - overhead);
        let result = run(
            ReviewedSource {
                provenance: &provenance,
                ..base
            },
            EXTRACT,
            &[part],
            &mut work,
        );
        assert_eq!(result.is_ok(), len <= max);
    }

    let padded = format!("é{text}é");
    let source = ReviewedSource {
        original: padded.as_bytes(),
        ..base
    };
    for start in [0, 1, 2, 3] {
        let result = run(
            source,
            EXTRACT,
            &[Part {
                start,
                end: 2 + text.len(),
                ..part
            }],
            &mut work,
        );
        assert_eq!(result.is_ok(), start == 2);
    }
    for end in [
        0,
        1,
        2,
        2 + text.len(),
        3 + text.len(),
        4 + text.len(),
        5 + text.len(),
    ] {
        let result = run(
            source,
            EXTRACT,
            &[Part {
                start: 2,
                end,
                ..part
            }],
            &mut work,
        );
        assert_eq!(result.is_ok(), end == 2 + text.len());
    }
    for source in [
        ReviewedSource {
            license: "ODC-By",
            license_version: "1.0",
            ..base
        },
        ReviewedSource {
            license: "CC-BY-3.0",
            ..base
        },
        ReviewedSource {
            attribution: " \r\n",
            ..base
        },
        ReviewedSource {
            clearance: "",
            ..base
        },
    ] {
        assert!(matches!(
            run(source, EXTRACT, &[part], &mut work),
            Err(ReviewError::InvalidRecord(Error::Invalid(_)))
        ));
    }
}

fn check_large_raw_streams(tools: &CheckedInputs<'_>, scratch: &Scratch) {
    let mut work = scratch.file("raw-stream-lengths");
    let marker_text = MARKER.repeat(160);
    let tile = " ".repeat(128) + "|";
    let tiled = |size| tile.repeat(size / tile.len()) + &tile[..size % tile.len()];
    let max = nacre_text::MAX_BYTES;
    for size in [0, 1, 2, max - 1, max, max + 1] {
        let original = if size == 0 {
            String::new()
        } else {
            format!("a{}", tiled(size - 1))
        };
        let rendered = format!("{marker_text}a");
        let ids = tools.tokenizer.encode(&rendered).unwrap();
        let sources = [
            reviewed_source("original-first", marker_text.as_bytes()),
            reviewed_source("original-second", original.as_bytes()),
        ];
        let parts = [
            Part {
                source: 0,
                start: 0,
                end: marker_text.len(),
                join: "",
            },
            Part {
                source: 1,
                start: 0,
                end: 1,
                join: "",
            },
        ];
        assert_eq!(
            check_form_at(
                tools,
                FormInput {
                    kind: 0,
                    transform: EXTRACT,
                    sources: &sources,
                    parts: &parts
                },
                rendered.as_bytes(),
                &ids,
                &mut work,
            )
            .is_ok(),
            (1..=max).contains(&size)
        );
    }
    for size in [max - 1, max, max + 1] {
        let tail = tiled(size - marker_text.len());
        let rendered = [marker_text.as_str(), tail.as_str()].concat();
        let ids = if size <= max {
            tools.tokenizer.encode(&rendered).unwrap()
        } else {
            vec![MARKER_ID; 160]
        };
        let sources = [
            reviewed_source("render-first", marker_text.as_bytes()),
            reviewed_source("render-second", tail.as_bytes()),
        ];
        let parts = [
            Part {
                source: 0,
                start: 0,
                end: marker_text.len(),
                join: "",
            },
            Part {
                source: 1,
                start: 0,
                end: tail.len(),
                join: "",
            },
        ];
        assert_eq!(
            check_form_at(
                tools,
                FormInput {
                    kind: 0,
                    transform: EXTRACT,
                    sources: &sources,
                    parts: &parts
                },
                rendered.as_bytes(),
                &ids,
                &mut work,
            )
            .is_ok(),
            size <= max
        );
    }
    let text = " ".repeat(16_776_192);
    let source = [reviewed_source("d3-hold", text.as_bytes())];
    let parts = [Part {
        source: 0,
        start: 0,
        end: text.len(),
        join: "",
    }];
    assert!(matches!(
        check_form_at(
            tools, FormInput { kind: 0, transform: EXTRACT, sources: &source, parts: &parts },
            text.as_bytes(), &[MARKER_ID; 160], &mut work,
        ),
        Err(ReviewError::Incomplete(error)) if error.to_string() == "pinned pre-tokenizer retry limit"
    ));
    let source = [reviewed_source("d3-retry", marker_text.as_bytes())];
    let parts = [Part {
        source: 0,
        start: 0,
        end: marker_text.len(),
        join: "",
    }];
    assert!(
        check_form_at(
            tools,
            FormInput {
                kind: 0,
                transform: EXTRACT,
                sources: &source,
                parts: &parts
            },
            marker_text.as_bytes(),
            &[MARKER_ID; 160],
            &mut work,
        )
        .is_ok()
    );
}

fn check_raw_dialogue_bounds(tools: &CheckedInputs<'_>, scratch: &Scratch) {
    let mut work = scratch.file("raw-dialogue-structure");
    let padding = MARKER.repeat(160);
    let user = format!(r#"{{"role":"user","content":"{padding}"}}"#);
    let tool = format!(r#"{{"name":"Inspect","description":"{padding}"}}"#);
    let fallback = tools
        .tokenizer
        .render_chat_json(format!(r#"{{"messages":[{user}]}}"#).as_bytes())
        .unwrap();
    let mut run = |raw: &str, accepted, expected_error: Option<Error>| {
        let rendered = tools
            .tokenizer
            .render_chat_json(raw.as_bytes())
            .unwrap_or_else(|_| fallback.clone());
        let ids = tools.tokenizer.encode(&rendered).unwrap();
        let sources = [reviewed_source("dialogue-shape", raw.as_bytes())];
        let parts = [Part {
            source: 0,
            start: 0,
            end: raw.len(),
            join: "",
        }];
        let result = check_form_at(
            tools,
            FormInput {
                kind: 4,
                transform: CHAT,
                sources: &sources,
                parts: &parts,
            },
            rendered.as_bytes(),
            &ids,
            &mut work,
        );
        assert_eq!(
            result.is_ok(),
            accepted,
            "raw dialogue length {}: {result:?}",
            raw.len()
        );
        if let Some(expected) = expected_error {
            assert!(
                matches!(result, Err(ReviewError::InvalidRecord(error)) if error.to_string() == expected.to_string())
            );
        }
    };
    let repeat = |row: &str, count| {
        std::iter::repeat_n(row, count)
            .collect::<Vec<_>>()
            .join(",")
    };
    for count in [0, 1, 2, 4095, 4096, 4097] {
        let messages = repeat(r#"{"role":"user","content":""}"#, count);
        run(
            &format!(r#"{{"messages":[{messages}],"tools":[{tool}]}}"#),
            count <= 4096,
            None,
        );
        let content = repeat(r#""""#, count);
        run(
            &format!(r#"{{"messages":[{user},{{"role":"user","content":[{content}]}}]}}"#),
            count <= 4096,
            None,
        );
        let keys = (0..count)
            .map(|key| format!(r#""k{key}":null"#))
            .collect::<Vec<_>>()
            .join(",");
        run(
            &format!(
                r#"{{"messages":[{user}],"tools":[{{"name":"Inspect","parameters":{{{keys}}}}}]}}"#
            ),
            count <= 4096,
            (count > 4096).then_some(nacre_text::Error::Invalid("JSON object fanout").into()),
        );
    }
    for count in [0, 1, 2, 127, 128, 129] {
        let roster = repeat(r#"{"name":"Inspect","defer_loading":true}"#, count);
        run(
            &format!(r#"{{"messages":[{user}],"tools":[{roster}]}}"#),
            count <= 128,
            None,
        );
        let calls = repeat(r#"{"name":"Inspect","arguments":{}}"#, count);
        run(
            &format!(r#"{{"messages":[{user},{{"role":"assistant","tool_calls":[{calls}]}}]}}"#),
            count <= 128,
            None,
        );
        let args = (0..count)
            .map(|key| format!(r#""k{key}":null"#))
            .collect::<Vec<_>>()
            .join(",");
        run(
            &format!(
                r#"{{"messages":[{user},{{"role":"assistant","tool_calls":[{{"name":"Inspect","arguments":{{{args}}}}}]}}]}}"#
            ),
            count <= 128,
            None,
        );
    }
    for nested in [0, 1, 9, 10, 11] {
        let value = format!("{}0{}", "[".repeat(nested), "]".repeat(nested));
        run(
            &format!(
                r#"{{"messages":[{user},{{"role":"assistant","tool_calls":[{{"name":"Inspect","arguments":{{"n":{value}}}}}]}}]}}"#
            ),
            nested <= 10,
            None,
        );
    }
    let tile = " ".repeat(128) + "|";
    for count in [16_777_215, 16_777_216, 16_777_217] {
        let mut raw = String::from(r#"{"messages":[{"role":"user","content":""#);
        let suffix = r#""}],"tools":[]}"#;
        let tiles = (count - raw.len() - suffix.len()) / tile.len() - 1;
        raw.push_str(&tile.repeat(tiles));
        raw.push_str(suffix);
        raw.push_str(&" ".repeat(count - raw.len()));
        assert_eq!(raw.len(), count);
        run(
            &raw,
            count <= 16_777_216,
            (count > 16_777_216).then_some(
                nacre_codec::Error::LengthLimit {
                    length: 16_777_223,
                    max: 16_777_222,
                }
                .into(),
            ),
        );
    }
}

fn check_form_meters(tools: &CheckedInputs<'_>, scratch: &Scratch) {
    let rendered = MARKER.repeat(160);
    let ids = vec![MARKER_ID; 160];
    let sources = [reviewed_source("retained-history", rendered.as_bytes())];
    let parts = [Part {
        source: 0,
        start: 0,
        end: rendered.len(),
        join: "",
    }];
    let (key, mut objects) = raw_form(
        FormInput {
            kind: 0,
            transform: EXTRACT,
            sources: &sources,
            parts: &parts,
        },
        rendered.as_bytes(),
        &ids,
    );
    let document: Document = get(&objects, ObjectKind::Document, key.id);
    let row = CatalogRecord {
        role: InventoryRole::Retained,
        ..loss_row(0, document.sources.as_slice(), key, 0)
    };
    let history = CatalogRecord {
        role: InventoryRole::Retired,
        candidate: None,
        ..row
    };
    let rows = [row, history];
    let authority = [(
        rows[0].id,
        FrozenForm {
            document: key,
            kind: 0,
        },
    )]
    .into();
    let near = item(
        tools.tokenizer,
        tools.importer,
        MARKER.repeat(161).as_bytes(),
    );
    objects.extend(near.objects().clone());
    let near_document: Document = get(&objects, ObjectKind::Document, near.document().id);
    let near_row = loss_row(1, near_document.sources.as_slice(), near.document(), 0);
    let family_rows = [
        CatalogRecord { ..rows[0] },
        CatalogRecord { ..rows[1] },
        near_row,
    ];
    let mut work = scratch.file("raw-form-meters");
    let run = |supply, records, work: &mut File| {
        tools
            .form(&objects, records, &authority, &[], supply, work)
            .map(|checked| checked.problems(Vec::new(), LIMITS).unwrap())
    };
    let want = run(budget(FAMILY_LIMITS), &rows, &mut work).unwrap();
    for (name, field) in FIELDS {
        let expected = (name == "catalog tokenization bytes").then_some(rendered.len());
        check_limit(
            "raw form with history",
            name,
            field,
            expected,
            |preparation| match run(
                ReviewBudget {
                    preparation,
                    family: FAMILY_LIMITS,
                },
                &rows,
                &mut work,
            ) {
                Ok(problems) => {
                    assert_eq!(problems, want);
                    Ok(())
                }
                Err(ReviewError::Incomplete(error)) => Err(error.to_string()),
                Err(error) => panic!("unexpected raw form result: {error:?}"),
            },
        );
    }
    let mut allowance = usize::MAX;
    assert!(matches!(
        CatalogLimits::charge(&mut allowance, usize::MAX, 2, "catalog input bytes"),
        Err(Error::Limit("catalog input bytes"))
    ));
    assert_eq!(allowance, usize::MAX);

    let spill = budget(FamilyBudget {
        index_bytes: 0,
        pair_bytes: 0,
        ..FAMILY_LIMITS
    });
    for copies in [1, 2, 4, 8] {
        let history: Vec<_> = (0..copies).map(|_| CatalogRecord { ..rows[1] }).collect();
        let demand = 49 * (2 + copies as u64);
        for limit in [demand - 1, demand, demand + 1] {
            let mut disk = scratch.disk(limit);
            let result = review_catalog(
                ReviewInput {
                    preimages: &objects,
                    catalog: &history,
                    other_splits: vec![],
                    links: &[],
                    suites: &[],
                    forms: Some(FormReviews {
                        importer: tools.importer,
                        documents: &authority,
                        approved_generators: &[],
                    }),
                },
                tools.tokenizer,
                spill,
                &mut work,
                &mut disk,
                |_, _, _| panic!("history-only fixture cannot join"),
            );
            if limit < demand {
                assert!(matches!(result, Err(ReviewError::Incomplete(error))
                    if error.to_string() == Error::Limit("catalog family scratch bytes").to_string()));
            } else {
                assert_eq!(result.unwrap().families().len(), 1);
            }
            assert_eq!(disk.remaining(), limit);
            assert_eq!(work.metadata().unwrap().len(), 0);
        }
        println!(
            "family scratch for {copies} historical rows: {} refused, {demand} and {} passed",
            demand - 1,
            demand + 1
        );
    }

    let links = [FamilyLink {
        first: rows[0].id,
        second: family_rows[2].id,
        relationship: Relationship::Revision,
    }];
    let mut disk = scratch.disk(4096);
    let mut run_join = |record_join: fn(&Hash, &Hash, JoinReason) -> io::Result<()>| {
        review_catalog(
            ReviewInput {
                preimages: &objects,
                catalog: &family_rows,
                other_splits: vec![],
                links: &links,
                suites: &[],
                forms: Some(FormReviews {
                    importer: tools.importer,
                    documents: &authority,
                    approved_generators: &[],
                }),
            },
            tools.tokenizer,
            spill,
            &mut work,
            &mut disk,
            record_join,
        )
    };
    assert!(
        matches!(run_join(|_, _, _| Err(io::Error::other("test join refusal"))),
        Err(ReviewError::Incomplete(error)) if error.to_string() == "test join refusal")
    );
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_join(|_, _, _| panic!("test join unwind"))
    }));
    assert!(unwind.is_err());
    assert!(run_join(|_, _, _| Ok(())).is_ok());
    assert_eq!(work.metadata().unwrap().len(), 0);
    assert_eq!(disk.remaining(), 4096);

    let want = run(budget(FAMILY_LIMITS), &family_rows, &mut work).unwrap();
    assert_eq!(want.len(), 1);
    let mut no_spill = File::open(scratch.0.join("raw-form-meters")).unwrap();
    // Index and pair allowances choose RAM or spill. A read-only scratch
    // file makes exhaustion visible at the RAM boundary. The same operations
    // succeed at zero with the ordinary writable file.
    for (field, name) in ["index", "pair", "workspace", "work"]
        .into_iter()
        .enumerate()
    {
        let mut minimum = 0u64;
        let mut maximum = 1u64;
        let allowance = |amount| {
            let mut family = FAMILY_LIMITS;
            match field {
                0 => family.index_bytes = usize::try_from(amount).unwrap(),
                1 => family.pair_bytes = usize::try_from(amount).unwrap(),
                2 => family.workspace_bytes = usize::try_from(amount).unwrap(),
                _ => family.work = amount,
            }
            family
        };
        let mut at = |amount| {
            let scratch = if field < 2 { &mut no_spill } else { &mut work };
            run(budget(allowance(amount)), &family_rows, scratch)
        };
        loop {
            match at(maximum) {
                Err(ReviewError::Incomplete(_)) => maximum *= 2,
                Ok(value) => {
                    assert_eq!(value, want);
                    break;
                }
                Err(error) => panic!("unexpected family result: {error:?}"),
            }
        }
        while maximum - minimum > 1 {
            let middle = minimum + (maximum - minimum) / 2;
            match at(middle) {
                Err(ReviewError::Incomplete(_)) => minimum = middle,
                Ok(value) => {
                    assert_eq!(value, want);
                    maximum = middle;
                }
                Err(error) => panic!("unexpected family result: {error:?}"),
            }
        }
        assert!(matches!(at(maximum - 1), Err(ReviewError::Incomplete(_))));
        assert_eq!(at(maximum).unwrap(), want);
        assert_eq!(at(maximum + 1).unwrap(), want);
        if field < 2 {
            for value in [0, 1, maximum - 1, maximum, maximum + 1] {
                assert_eq!(
                    run(budget(allowance(value)), &family_rows, &mut work).unwrap(),
                    want
                );
            }
        }
        println!("raw form family {name} demand {maximum}");
    }
}

fn check_family_scratch(tools: &CheckedInputs<'_>, scratch: &Scratch) {
    let mut work = scratch.file("family-scratch");
    let observe = work.try_clone().unwrap();
    for (count, index_bytes, pair_bytes, demand, sink_extent) in [
        (2, 196, 0, 17, 17),
        (2, 0, 0, 196, 17),
        (20, 0, 4560, 1960, 1960),
    ] {
        let mut objects = Preimages::new();
        let docs: Vec<Document> = (0..count)
            .map(|index| {
                let text = if count == 2 {
                    MARKER.repeat(160 + index)
                } else {
                    format!("independent-{index}")
                };
                let imported = item(tools.tokenizer, tools.importer, text.as_bytes());
                objects.extend(imported.objects().clone());
                get(&objects, ObjectKind::Document, imported.document().id)
            })
            .collect();
        let rows: Vec<_> = docs
            .iter()
            .enumerate()
            .map(|(index, doc)| behavior(index as u8, doc.sources.as_slice()))
            .collect();
        let link = [FamilyLink {
            first: rows[0].id,
            second: rows[1].id,
            relationship: Relationship::Revision,
        }];
        let supply = budget(FamilyBudget {
            index_bytes,
            pair_bytes,
            ..FAMILY_LIMITS
        });
        for (limit, mode) in [
            (demand - 1, 0),
            (demand, 0),
            (demand + 1, 0),
            (demand, 1),
            (demand, 2),
            (demand, 0),
        ] {
            let mut disk = scratch.disk(limit);
            let mut seen = 0;
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                review_catalog(
                    ReviewInput {
                        preimages: &objects,
                        catalog: &rows,
                        other_splits: Vec::new(),
                        links: if count == 2 { &[] } else { &link },
                        suites: &[],
                        forms: None,
                    },
                    tools.tokenizer,
                    supply,
                    &mut work,
                    &mut disk,
                    |_, _, reason| {
                        seen = observe.metadata()?.len();
                        assert_eq!(seen, sink_extent);
                        assert_eq!(matches!(reason, JoinReason::Shingles(_)), count == 2);
                        match mode {
                            1 => Err(io::Error::other("test sink error")),
                            2 => panic!("test sink unwind"),
                            _ => Ok(()),
                        }
                    },
                )
            }));
            let sink_error = if count == 2 {
                "shingle pair visitor: test sink error"
            } else {
                "test sink error"
            };
            match (limit < demand, mode) {
                (true, _) => assert_scratch_limit(result.unwrap()),
                (_, 1) => assert!(matches!(result, Ok(Err(ReviewError::Incomplete(error)))
                    if error.to_string() == sink_error)),
                (_, 2) => assert!(result.is_err()),
                _ => assert!(matches!(result, Ok(Ok(_)))),
            }
            assert_eq!(seen, if limit < demand { 0 } else { sink_extent });
            assert_eq!(disk.remaining(), limit);
            assert_eq!(observe.metadata().unwrap().len(), 0);
        }
        println!(
            "{count} groups with index RAM {index_bytes} and pair RAM {pair_bytes}: {} refused, {demand} and {} passed",
            demand - 1,
            demand + 1
        );
    }

    let path = scratch.0.join("family-scratch");
    let mut readonly = File::open(&path).unwrap();
    let mut append = OpenOptions::new()
        .read(true)
        .append(true)
        .open(&path)
        .unwrap();
    let imported = item(tools.tokenizer, tools.importer, b"original");
    let doc: Document = get(
        imported.objects(),
        ObjectKind::Document,
        imported.document().id,
    );
    let rows = [behavior(1, doc.sources.as_slice())];
    let run = |file: &mut File, disk: &mut ScratchDisk| {
        review_catalog(
            ReviewInput {
                preimages: imported.objects(),
                catalog: &rows,
                other_splits: Vec::new(),
                links: &[],
                suites: &[],
                forms: None,
            },
            tools.tokenizer,
            budget(FamilyBudget {
                index_bytes: 0,
                ..FAMILY_LIMITS
            }),
            file,
            disk,
            |_, _, _| panic!("the single record has no join"),
        )
    };
    for old in [0, 1, 2] {
        for limit in [97, 98, 99] {
            work.set_len(old).unwrap();
            let mut disk = scratch.disk(limit);
            for (access, file) in [("read-only", &mut readonly), ("append-only", &mut append)] {
                let result = run(file, &mut disk);
                let refused = matches!(result, Err(ReviewError::Incomplete(_)));
                println!(
                    "{access} scratch at {old} B with {limit} B allowance: expected refused, observed refused={refused}"
                );
                assert!(refused);
                assert_eq!(disk.remaining(), limit);
                assert_eq!(observe.metadata().unwrap().len(), old);
            }
            let retry = run(&mut work, &mut disk);
            if limit < 98 {
                assert_scratch_limit(retry);
            } else {
                assert_eq!(retry.unwrap().families().len(), 1);
            }
            assert_eq!(disk.remaining(), limit);
            assert_eq!(observe.metadata().unwrap().len(), 0);
        }
    }
}

fn assert_scratch_limit(result: Result<ReviewedCatalog<'_>, ReviewError>) {
    assert!(matches!(result, Err(ReviewError::Incomplete(error))
        if error.to_string().contains("catalog family scratch bytes")));
}

fn check_scratch_overlap(tools: &CheckedInputs<'_>, scratch: &Scratch) {
    let mut objects = Preimages::new();
    let docs = [b"stream-0", b"stream-1"].map(|bytes| {
        let imported = item(tools.tokenizer, tools.importer, bytes);
        objects.extend(imported.objects().clone());
        get::<Document>(&objects, ObjectKind::Document, imported.document().id)
    });
    let rows = [
        behavior(0, docs[0].sources.as_slice()),
        behavior(1, docs[1].sources.as_slice()),
    ];
    let links = [FamilyLink {
        first: rows[0].id,
        second: rows[1].id,
        relationship: Relationship::Revision,
    }];
    let input = || ReviewInput {
        preimages: &objects,
        catalog: &rows,
        links: &links,
        other_splits: Vec::new(),
        suites: &[],
        forms: None,
    };
    let supply = budget(FamilyBudget {
        index_bytes: 0,
        ..FAMILY_LIMITS
    });
    let mut first = scratch.file("scratch-first");
    let mut second = scratch.file("scratch-second");
    let observe_first = first.try_clone().unwrap();
    let observe_second = second.try_clone().unwrap();
    for total in [391, 392, 393] {
        let mut outer = scratch.disk(196);
        let mut inner = scratch.disk(total - 196);
        let mut inner_joined = false;
        review_catalog(
            input(),
            tools.tokenizer,
            supply,
            &mut first,
            &mut outer,
            |_, _, _| {
                assert_eq!(observe_first.metadata()?.len(), 196);
                let result = review_catalog(
                    input(),
                    tools.tokenizer,
                    supply,
                    &mut second,
                    &mut inner,
                    |_, _, _| {
                        assert_eq!(
                            observe_first.metadata()?.len() + observe_second.metadata()?.len(),
                            392
                        );
                        inner_joined = true;
                        Ok(())
                    },
                );
                if total < 392 {
                    assert_scratch_limit(result);
                } else {
                    assert!(result.is_ok());
                }
                assert_eq!(observe_second.metadata()?.len(), 0);
                assert_eq!(observe_first.metadata()?.len(), 196);
                Ok(())
            },
        )
        .unwrap();
        println!(
            "overlapping spill supply {total} B, demand 392 B: expected second review admitted={}, observed={inner_joined}",
            total >= 392
        );
        assert_eq!(inner_joined, total >= 392);
        assert_eq!(outer.remaining() + inner.remaining(), total);
        assert_eq!(observe_first.metadata().unwrap().len(), 0);
    }
}

fn check_shared_rendering(tools: &CheckedInputs<'_>, scratch: &Scratch) {
    let rendered = MARKER.repeat(160);
    let ids = vec![MARKER_ID; 160];
    let parts = [Part {
        source: 0,
        start: 0,
        end: rendered.len(),
        join: "",
    }];
    let [first, second] = ["first", "second"].map(|revision| {
        let sources = [reviewed_source(revision, rendered.as_bytes())];
        raw_form(
            FormInput {
                kind: 0,
                transform: EXTRACT,
                sources: &sources,
                parts: &parts,
            },
            rendered.as_bytes(),
            &ids,
        )
    });
    assert_ne!(first.0, second.0);
    let documents = [
        get::<Document>(&first.1, ObjectKind::Document, first.0.id),
        get::<Document>(&second.1, ObjectKind::Document, second.0.id),
    ];
    assert_eq!(documents[0].rendered, documents[1].rendered);
    let keys = [first.0, second.0];
    let mut objects = first.1;
    objects.extend(second.1);
    let rows = [0, 1].map(|i| loss_row(i as u8, documents[i].sources.as_slice(), keys[i], 0));
    let authority = [0, 1]
        .map(|i| {
            (
                rows[i].id,
                FrozenForm {
                    document: keys[i],
                    kind: 0,
                },
            )
        })
        .into();
    let demand = rendered.len();
    assert_eq!(demand, 1120);
    let mut work = scratch.file("shared-rendering");
    for limit in [
        demand - 1,
        demand,
        demand + 1,
        2 * demand - 1,
        2 * demand,
        2 * demand + 1,
    ] {
        let mut budget = budget(FAMILY_LIMITS);
        budget.preparation.tokenization_bytes = limit;
        let result = tools.form(&objects, &rows, &authority, &[], budget, &mut work);
        if limit < demand {
            assert!(matches!(result, Err(ReviewError::Incomplete(error))
                if error.to_string() == Error::Limit("catalog tokenization bytes").to_string()));
        } else {
            assert!(matches!(
                result,
                Err(ReviewError::Blocked(FamilyBlock::ExactCopyCheck))
            ));
        }
    }
}

fn check_raw_suite(
    tools: &CheckedInputs<'_>,
    evidence: SuiteEvidence,
    count: usize,
    kind: u8,
    mut body: Vec<u8>,
    work: &mut File,
) -> Result<(), ReviewError> {
    let imported = item(
        tools.tokenizer,
        tools.importer,
        evidence.original.as_bytes(),
    );
    let mut objects = imported.objects().clone();
    let document: Document = get(&objects, ObjectKind::Document, imported.document().id);
    let focal = document.sources.as_slice()[0];
    let template: Source = get(&objects, ObjectKind::Source, focal);
    let mut roster = vec![focal];
    for ordinal in 1..count {
        let source = Source {
            revision: BoundedString::new(format!("suite-boundary-{ordinal}")).unwrap(),
            ..template.clone()
        };
        roster.push(put(&mut objects, ObjectKind::Source, &source));
    }
    roster.truncate(count);
    roster.sort_unstable();
    // Review a valid inventory when the raw Problem roster itself is empty
    // or over limit. This lets that wire reach the suite ingress.
    let mut member_sources = if roster.is_empty() {
        vec![focal]
    } else {
        roster.clone()
    };
    member_sources.truncate(4096);
    let rows = [CatalogRecord {
        candidate: Some(FamilyCandidate::Behavior {
            kind: kind.clamp(7, 24),
        }),
        ..behavior(0, &member_sources)
    }];
    let mut wire = vec![2, 0];
    template.original.encode(&mut wire);
    VarU64(roster.len() as u64).encode(&mut wire);
    for id in roster {
        id.encode(&mut wire);
    }
    kind.encode(&mut wire);
    wire.append(&mut body);
    let variants = [prefixes::Variant {
        id: rows[0].id,
        sources: &member_sources,
    }];
    let recipes = evidence.recipes(focal, &wire, &variants);
    let pins = [supplied_suite(wire, &variants, &recipes)];
    let reviewed = review_catalog(
        ReviewInput {
            preimages: &objects,
            suites: &pins,
            forms: None,
            catalog: &rows,
            other_splits: Vec::new(),
            links: &[],
        },
        tools.tokenizer,
        budget(FAMILY_LIMITS),
        work,
        &mut tools.scratch.disk(u64::MAX),
        |_, _, _| Ok(()),
    )?;
    let problems = reviewed.problems(pins.to_vec(), LIMITS)?;
    let [problem] = problems.as_slice() else {
        panic!("one reviewed suite must yield one Problem");
    };
    prefixes::stage_one(tools.tokenizer, problem).map_err(ReviewError::from)
}

fn assert_raw_suite(result: Result<(), ReviewError>, expected: Option<Error>) {
    match (result, expected) {
        (Ok(()), None) => {}
        (Err(ReviewError::InvalidRecord(actual)), Some(expected))
        | (
            Err(ReviewError::InvalidSuite(prefixes::Failure { cause: actual, .. })),
            Some(expected),
        ) => {
            assert_eq!(actual.to_string(), expected.to_string());
        }
        pair => panic!("unexpected raw suite result: {pair:?}"),
    }
}

fn guard_prompt(count: usize) -> Vec<u32> {
    let mut prompt = vec![SUITE_PADDING; count - nacre_text::GUARD_SUFFIX.len()];
    prompt.extend_from_slice(&nacre_text::GUARD_SUFFIX);
    prompt
}

fn exact_wire(prompt: &[u32], minimum: u8, answer: &[u32]) -> Vec<u8> {
    let mut bytes = VarU64(prompt.len() as u64).encode_to_vec();
    for id in prompt {
        id.encode(&mut bytes);
    }
    bytes.extend([minimum, 0, 1]);
    VarU64(answer.len() as u64).encode(&mut bytes);
    for id in answer {
        id.encode(&mut bytes);
    }
    bytes
}

fn raw_tool_edge(
    letter: u8,
    count: usize,
    next: u8,
    step: i32,
    forbidden: bool,
) -> nacre_exam::Transition {
    use nacre_exam::{Action, Call, Cell, Reference, Transition};
    let mut output = vec![nacre_text::CALL_OPEN];
    output.extend(std::iter::repeat_n(u32::from(letter - 33), count));
    output.extend([nacre_text::CALL_CLOSE, nacre_text::OBSERVATION]);
    let reply = if next == u8::MAX {
        Vec::new()
    } else {
        [
            &[nacre_text::RESPONSE_OPEN, 18, nacre_text::RESPONSE_CLOSE][..],
            &nacre_text::GUARD_SUFFIX,
        ]
        .concat()
    };
    Transition {
        call: Call {
            name: BoundedString::new(char::from(letter).to_string().repeat(count)).unwrap(),
            args: list(Vec::new()),
        },
        action: Action {
            require: list(vec![Cell {
                index: 0,
                value: step,
            }]),
            assign: list(vec![Cell {
                index: 0,
                value: step + 1,
            }]),
            forbidden,
        },
        next,
        reply: list(reply),
        reference: Reference {
            output: list(output),
        },
    }
}

fn raw_tool(length: usize, prompt: usize) -> nacre_exam::Guard {
    use nacre_exam::{State, ToolTask, TurnNode};
    nacre_exam::Guard {
        prompt: list(guard_prompt(prompt)),
        minimum: 1,
        check: Check::Tool(ToolTask {
            state: State {
                initial: list(vec![0]),
                goal: list(vec![3]),
                protected: 0,
            },
            turns: list(vec![
                TurnNode {
                    edges: list(vec![raw_tool_edge(b'C', 18, 1, 0, false)]),
                },
                TurnNode {
                    edges: list(vec![raw_tool_edge(b'D', 18, 2, 1, false)]),
                },
                TurnNode {
                    edges: list(vec![
                        raw_tool_edge(b'E', 18, u8::MAX, 2, false),
                        raw_tool_edge(b'F', length, u8::MAX, 2, true),
                    ]),
                },
            ]),
        }),
    }
}

fn guard_header(guard: &nacre_exam::Guard, selector: u8) -> Vec<u8> {
    let mut wire = guard.prompt.encode_to_vec();
    guard.minimum.encode(&mut wire);
    selector.encode(&mut wire);
    wire
}

fn check_raw_guard_fields(tools: &CheckedInputs<'_>, scratch: &Scratch) {
    use nacre_exam::{Field, Guard, Reference, State, Target, ToolTask, TurnNode};

    let mut work = scratch.file("raw-guard-fields");
    let mut run = |kind, guard: &Guard, raw: Option<Vec<u8>>, expected: Option<Error>| {
        let mut evidence = SuiteEvidence::default();
        match &guard.check {
            Check::Target(target) => {
                evidence.ids(
                    tools.tokenizer,
                    prefixes::Site::GuardPrompt(0),
                    guard.prompt.as_slice(),
                    None,
                );
                evidence.ids(
                    tools.tokenizer,
                    prefixes::Site::Object,
                    target.reference.output.as_slice(),
                    None,
                );
            }
            Check::Tool(task) => evidence.tool(tools.tokenizer, task, 0, guard.prompt.as_slice()),
            Check::Exact(_) => unreachable!(),
        }
        let wire = raw.unwrap_or_else(|| guard.encode_to_vec());
        assert_raw_suite(
            check_raw_suite(tools, evidence, 1, kind, wire, &mut work),
            expected,
        );
    };
    let single_turn = |edges| Guard {
        prompt: list(guard_prompt(3)),
        minimum: 1,
        check: Check::Tool(ToolTask {
            state: State {
                initial: list(vec![0]),
                goal: list(vec![1]),
                protected: 0,
            },
            turns: list(vec![TurnNode { edges }]),
        }),
    };
    let object_guard = |fields: Vec<Field>| {
        let json = fields
            .iter()
            .map(|field| {
                let Value::String(value) = &field.value else {
                    unreachable!()
                };
                format!(r#""{}":"{}""#, field.key.as_str(), value.as_str())
            })
            .collect::<Vec<_>>()
            .join(",");
        let mut ids = tools.tokenizer.encode(&format!("{{{json}}}")).unwrap();
        ids.push(nacre_text::USER);
        Guard {
            prompt: list(guard_prompt(3)),
            minimum: 1,
            check: Check::Target(Target {
                object: list(fields),
                reference: Reference { output: list(ids) },
            }),
        }
    };
    for count in [0, 1, 2] {
        let edge = raw_tool_edge(b'C', count, u8::MAX, 0, false);
        run(
            19,
            &single_turn(list(vec![edge])),
            None,
            (count == 0)
                .then_some(nacre_text::Error::Invalid("empty or duplicate function name").into()),
        );
        let guard = object_guard(vec![Field {
            key: BoundedString::new("x".repeat(count)).unwrap(),
            value: Value::String(BoundedString::new(String::new()).unwrap()),
        }]);
        run(
            18,
            &guard,
            None,
            (count == 0).then_some(nacre_text::Error::Invalid("guard field name").into()),
        );
    }
    let letters = (b'A'..=b'Z').chain(b'a'..=b'z');
    for count in [31, 32, 33] {
        let edges: Vec<_> = letters
            .clone()
            .take(count)
            .enumerate()
            .map(|(index, letter)| raw_tool_edge(letter, 1, u8::MAX, 0, index != 0))
            .collect();
        let guard = single_turn(list(edges[..count.min(32)].to_vec()));
        let raw = (count == 33).then(|| {
            let Check::Tool(task) = &guard.check else {
                unreachable!()
            };
            let mut wire = guard_header(&guard, 2);
            task.state.encode(&mut wire);
            1u8.encode(&mut wire);
            list::<_, 33>(edges).encode(&mut wire);
            wire
        });
        run(
            19,
            &guard,
            raw,
            (count > 32).then_some(codec_limit(count, 32)),
        );

        let mut guard = raw_tool(18, 3);
        let Check::Tool(task) = &mut guard.check else {
            unreachable!()
        };
        let mut turns = task.turns.clone().into_inner();
        let mut edges = turns[0].edges.clone().into_inner();
        for letter in letters
            .clone()
            .filter(|letter| !matches!(letter, b'C'..=b'F'))
            .take(count - 3)
        {
            edges.push(raw_tool_edge(letter, 1, turns.len() as u8, 0, false));
            turns.push(TurnNode {
                edges: list(vec![raw_tool_edge(letter, 1, u8::MAX, 1, true)]),
            });
        }
        // The extra turn in the over-limit wire need not be connected.
        // Keep the 32-turn form fully reachable for evidence replay.
        if count == 33 {
            edges.pop();
        }
        edges.sort_by_cached_key(|edge| edge.call.encode_to_vec());
        turns[0].edges = list(edges);
        task.turns = list(turns[..count.min(32)].to_vec());
        let raw = (count == 33).then(|| {
            let Check::Tool(task) = &guard.check else {
                unreachable!()
            };
            let mut wire = guard_header(&guard, 2);
            task.state.encode(&mut wire);
            list::<_, 33>(turns).encode(&mut wire);
            wire
        });
        run(
            20,
            &guard,
            raw,
            (count > 32).then_some(codec_limit(count, 32)),
        );

        let edge = raw_tool_edge(b'C', count.min(32), u8::MAX, 0, false);
        let guard = single_turn(list(vec![edge.clone()]));
        let raw = (count == 33).then(|| {
            let Check::Tool(task) = &guard.check else {
                unreachable!()
            };
            let mut wire = guard_header(&guard, 2);
            task.state.encode(&mut wire);
            wire.extend([1, 1]);
            field(&mut wire, "C".repeat(count).as_bytes());
            edge.call.args.encode(&mut wire);
            edge.action.encode(&mut wire);
            edge.next.encode(&mut wire);
            edge.reply.encode(&mut wire);
            edge.reference.encode(&mut wire);
            wire
        });
        run(
            19,
            &guard,
            raw,
            (count > 32).then_some(codec_limit(count, 32)),
        );

        let guard = object_guard(vec![Field {
            key: BoundedString::new("x".repeat(count.min(32))).unwrap(),
            value: Value::String(BoundedString::new(String::new()).unwrap()),
        }]);
        let raw = (count == 33).then(|| {
            let Check::Target(target) = &guard.check else {
                unreachable!()
            };
            let mut wire = guard_header(&guard, 1);
            1u8.encode(&mut wire);
            field(&mut wire, "x".repeat(count).as_bytes());
            target.object.as_slice()[0].value.encode(&mut wire);
            target.reference.encode(&mut wire);
            wire
        });
        run(
            18,
            &guard,
            raw,
            (count > 32).then_some(codec_limit(count, 32)),
        );
    }
    for count in [0, 1, 2, 15, 16, 17] {
        let fields: Vec<_> = (b'a'..)
            .take(count)
            .map(|key| Field {
                key: BoundedString::new(char::from(key).to_string()).unwrap(),
                value: Value::String(BoundedString::new(String::new()).unwrap()),
            })
            .collect();
        let guard = object_guard(fields[..count.min(16)].to_vec());
        let raw = (count == 17).then(|| {
            let Check::Target(target) = &guard.check else {
                unreachable!()
            };
            let mut wire = guard_header(&guard, 1);
            list::<_, 17>(fields).encode(&mut wire);
            target.reference.encode(&mut wire);
            wire
        });
        run(
            18,
            &guard,
            raw,
            (count > 16).then_some(codec_limit(count, 16)),
        );
    }
    for count in [0, 1, 2, 127, 128, 129] {
        let guard = object_guard(vec![Field {
            key: BoundedString::new("x".to_owned()).unwrap(),
            value: Value::String(BoundedString::new("a".repeat(count.min(128))).unwrap()),
        }]);
        let raw = (count == 129).then(|| {
            let Check::Target(target) = &guard.check else {
                unreachable!()
            };
            let mut wire = guard_header(&guard, 1);
            1u8.encode(&mut wire);
            target.object.as_slice()[0].key.encode(&mut wire);
            0u8.encode(&mut wire);
            field(&mut wire, "a".repeat(count).as_bytes());
            target.reference.encode(&mut wire);
            wire
        });
        run(
            18,
            &guard,
            raw,
            (count > 128).then_some(codec_limit(count, 128)),
        );
    }
    let empty = tools.tokenizer.encode("{}").unwrap();
    assert_eq!(empty.len(), 1);
    let space = tools.tokenizer.encode(" ").unwrap()[0];
    for count in [1usize, 2, 3, 63, 64, 65] {
        let mut output = vec![space; count.saturating_sub(2)];
        if count >= 2 {
            output.extend_from_slice(&empty);
        }
        output.push(nacre_text::USER);
        let mut guard = object_guard(Vec::new());
        let Check::Target(target) = &mut guard.check else {
            unreachable!()
        };
        target.reference.output = list(output[..count.min(64)].to_vec());
        let raw = (count == 65).then(|| {
            let mut wire = guard_header(&guard, 1);
            wire.push(0); // Empty Object.
            1u16.encode(&mut wire);
            list::<_, 65>(output).encode(&mut wire);
            wire
        });
        let expected = match count {
            1 => Some(nacre_codec::Error::InvalidValue("reference output count").into()),
            65 => Some(codec_limit(count, 64)),
            _ => None,
        };
        run(18, &guard, raw, expected);
    }
}

fn check_raw_suite_bounds(tools: &CheckedInputs<'_>, scratch: &Scratch) {
    use prefixes::Site::{Exact, GuardPrompt};
    let mut work = scratch.file("raw-suite-bounds");
    let stop = nacre_text::END_OF_TEXT;
    let exact = |kind, sources, prompt: &[u32], minimum, answer: &[u32], work: &mut File| {
        let mut evidence = SuiteEvidence::default();
        let valid_prompt = if prompt.iter().all(|&id| id < nacre_text::DECODED_VOCAB_SIZE) {
            prompt
        } else {
            &nacre_text::GUARD_SUFFIX
        };
        evidence.ids(tools.tokenizer, GuardPrompt(0), valid_prompt, None);
        evidence.ids(
            tools.tokenizer,
            Exact(0),
            &[answer, &[stop]].concat(),
            Some(stop),
        );
        check_raw_suite(
            tools,
            evidence,
            sources,
            kind,
            exact_wire(prompt, minimum, answer),
            work,
        )
    };
    for count in [0, 1, 2, 4095, 4096, 4097] {
        assert_raw_suite(
            exact(21, count, &nacre_text::GUARD_SUFFIX, 1, &[34], &mut work),
            (!(1..=4096).contains(&count)).then_some(Error::Invalid("catalog source roster")),
        );
    }
    for (kind, counts) in [(21, [255, 256, 257]), (24, [8191, 8192, 8193])] {
        for count in counts {
            for padding in [SUITE_PADDING, MARKER_ID] {
                let expected = match count {
                    257 => Some(codec_limit(count, 256)),
                    8191 => {
                        Some(nacre_codec::Error::InvalidValue("retrieval prompt length").into())
                    }
                    8193 => Some(codec_limit(count, 8192)),
                    _ => None,
                };
                let mut prompt = guard_prompt(count);
                prompt[..count - nacre_text::GUARD_SUFFIX.len()].fill(padding);
                assert_raw_suite(exact(kind, 1, &prompt, 1, &[34], &mut work), expected);
            }
        }
    }
    for id in [0, 1, 154854, 154855, 154856, 154879, 154880] {
        let prompt = [&[id][..], &nacre_text::GUARD_SUFFIX].concat();
        assert_raw_suite(
            exact(21, 1, &prompt, 1, &[34], &mut work),
            (id >= nacre_text::DECODED_VOCAB_SIZE)
                .then_some(nacre_text::Error::UndecodableId(id).into()),
        );
    }
    for minimum in [0, 1, 2, 62, 63, 64] {
        assert_raw_suite(
            exact(21, 1, &guard_prompt(3), minimum, &[34; 63], &mut work),
            (!(1..=63).contains(&minimum))
                .then_some(nacre_codec::Error::InvalidValue("guard minimum").into()),
        );
    }
    for generated in [63, 64, 65] {
        assert_raw_suite(
            exact(
                21,
                1,
                &guard_prompt(3),
                1,
                &vec![34; generated - 1],
                &mut work,
            ),
            (generated > 64).then_some(codec_limit(generated - 1, 63)),
        );
    }
    for count in [0, 1, 2, 31, 32, 33] {
        let prompt = guard_prompt(3);
        let mut evidence = SuiteEvidence::default();
        evidence.ids(tools.tokenizer, GuardPrompt(0), &prompt, None);
        let mut wire = list::<_, 8192>(prompt).encode_to_vec();
        wire.extend([1, 0]);
        VarU64(count as u64).encode(&mut wire);
        for index in 0..count {
            let id = 32 + index as u32;
            list::<_, 63>(vec![id]).encode(&mut wire);
            evidence.ids(tools.tokenizer, Exact(index), &[id, stop], Some(stop));
        }
        let expected = match count {
            0 => Some(Error::Invalid("suite empty Exact answers")),
            33 => Some(codec_limit(count, 32)),
            _ => None,
        };
        assert_raw_suite(
            check_raw_suite(tools, evidence, 1, 21, wire, &mut work),
            expected,
        );
    }

    // The full-size neighbors carry padding after a small valid guard.
    // Only the largest wire is rejected by the enclosing length check.
    let prompt = guard_prompt(3);
    let body = exact_wire(&prompt, 1, &[34]);
    let header = 2 + size_of::<Hash>() + 1 + size_of::<Hash>() + 1;
    for length in [1_048_575, 1_048_576, 1_048_577] {
        let mut evidence = SuiteEvidence::default();
        evidence.ids(tools.tokenizer, GuardPrompt(0), &prompt, None);
        evidence.ids(tools.tokenizer, Exact(0), &[34, stop], Some(stop));
        let mut wire = body.clone();
        wire.resize(length - header, 0);
        let expected = if length > 1_048_576 {
            codec_limit(length, 1_048_576)
        } else {
            nacre_codec::Error::TrailingBytes(length - header - body.len()).into()
        };
        assert_raw_suite(
            check_raw_suite(tools, evidence, 1, 21, wire, &mut work),
            Some(expected),
        );
    }
    for length in [8191, 8192, 8193] {
        let mut answer = vec![112_972; length / 512];
        for width in [256, 128, 64, 32, 16, 8, 4, 2, 1] {
            if (length % 512) & width != 0 {
                let part = tools.tokenizer.encode(&" ".repeat(width)).unwrap();
                assert_eq!(part.len(), 1);
                answer.extend(part);
            }
        }
        assert_eq!(tools.tokenizer.decode(&answer).unwrap().len(), length);
        assert_raw_suite(
            exact(21, 1, &guard_prompt(3), 1, &answer, &mut work),
            (length > 8192)
                .then_some(nacre_text::Error::Invalid("decoded span byte budget").into()),
        );
    }
    for generated in [63, 64, 65] {
        let guard = raw_tool(18 + generated - 63, 3);
        let Check::Tool(task) = &guard.check else {
            unreachable!()
        };
        let mut evidence = SuiteEvidence::default();
        evidence.tool(tools.tokenizer, task, 0, guard.prompt.as_slice());
        let result = check_raw_suite(tools, evidence, 1, 20, guard.encode_to_vec(), &mut work);
        if generated <= 64 {
            assert_raw_suite(result, None);
        } else {
            assert!(matches!(
                result,
                Err(ReviewError::InvalidSuite(prefixes::Failure {
                    site: Some(prefixes::Site::Call(2, 1)),
                    cause: Error::Invalid("suite reference output allowance"),
                }))
            ));
        }
    }
    for inputs in [255, 256, 257] {
        let guard = raw_tool(18, inputs - 2 * 6);
        let Check::Tool(task) = &guard.check else {
            unreachable!()
        };
        let mut evidence = SuiteEvidence::default();
        evidence.tool(tools.tokenizer, task, 0, guard.prompt.as_slice());
        assert_raw_suite(
            check_raw_suite(tools, evidence, 1, 20, guard.encode_to_vec(), &mut work),
            (inputs > 256).then_some(Error::Invalid("suite guard path input IDs")),
        );
    }
    for (period, repeats, pass) in [
        (15, 2, true),
        (15, 3, false),
        (15, 4, false),
        (16, 3, false),
        (17, 3, true),
    ] {
        let word: Vec<_> = (32..32 + period).collect();
        let answer = word.repeat(repeats);
        assert_raw_suite(
            exact(17, 1, &guard_prompt(3), 1, &answer, &mut work),
            (!pass).then_some(Error::Invalid("suite Exact feasibility")),
        );
    }

    for stop in [nacre_text::END_OF_TEXT, nacre_text::USER] {
        for split in [false, true] {
            let json = r#"{"x":1}"#;
            let mut ids = if split {
                json.chars()
                    .flat_map(|ch| tools.tokenizer.encode(&ch.to_string()).unwrap())
                    .collect()
            } else {
                tools.tokenizer.encode(json).unwrap()
            };
            ids.push(stop);
            let guard = nacre_exam::Guard {
                prompt: list(guard_prompt(3)),
                minimum: 1,
                check: Check::Target(nacre_exam::Target {
                    object: list(vec![nacre_exam::Field {
                        key: BoundedString::new("x".into()).unwrap(),
                        value: Value::Integer(1),
                    }]),
                    reference: nacre_exam::Reference {
                        output: list(ids.clone()),
                    },
                }),
            };
            for version in [0u16, 1, 2] {
                let mut wire = guard.encode_to_vec();
                let offset = wire.len() - 3 - ids.len() * size_of::<u32>();
                wire[offset..offset + 2].copy_from_slice(&version.to_le_bytes());
                let mut evidence = SuiteEvidence::default();
                evidence.ids(
                    tools.tokenizer,
                    GuardPrompt(0),
                    guard.prompt.as_slice(),
                    None,
                );
                evidence.ids(tools.tokenizer, prefixes::Site::Object, &ids, None);
                assert_raw_suite(
                    check_raw_suite(tools, evidence, 1, 18, wire, &mut work),
                    (version != 1).then_some(
                        nacre_codec::Error::UnsupportedVersion {
                            expected: 1,
                            actual: version,
                        }
                        .into(),
                    ),
                );
            }
        }
    }
}

fn codec_limit(length: usize, max: usize) -> Error {
    nacre_codec::Error::LengthLimit {
        length: length as u64,
        max,
    }
    .into()
}

fn graded_fixture(depth: usize, prompt: usize) -> nacre_exam::Scenario {
    graded_fixture_with_padding(depth, prompt, SUITE_PADDING)
}

fn graded_fixture_with_padding(depth: usize, prompt: usize, padding: u32) -> nacre_exam::Scenario {
    use nacre_exam::{Action, Cell, Choice, Node, Scenario, State};

    let nodes = (0..depth)
        .map(|step| {
            let terminal = step + 1 == depth;
            let good = Choice {
                token: 32,
                action: Action {
                    require: list(vec![Cell {
                        index: 0,
                        value: step as i32,
                    }]),
                    assign: list(vec![Cell {
                        index: 0,
                        value: step as i32 + 1,
                    }]),
                    forbidden: false,
                },
                next: if terminal { u8::MAX } else { step as u8 + 1 },
                reply: list(if terminal { Vec::new() } else { vec![padding] }),
            };
            let bad = Choice {
                token: 33,
                action: Action {
                    require: list(vec![]),
                    assign: list(vec![]),
                    forbidden: true,
                },
                next: u8::MAX,
                reply: list(vec![]),
            };
            Node {
                options: list(vec![good, bad]),
            }
        })
        .collect();
    Scenario {
        language: BoundedString::new("en".to_owned()).unwrap(),
        prompt: list(vec![padding; prompt]),
        state: State {
            initial: list(vec![0, 0]),
            goal: list(vec![depth as i32, 0]),
            protected: 2,
        },
        unknown: None,
        nodes: list(nodes),
    }
}

fn check_branch_comparison(tools: &CheckedInputs<'_>, scratch: &Scratch) {
    for (padding, alphabet) in [
        (SUITE_PADDING, NON_CHAT_IDS),
        (MARKER_ID, std::array::from_fn(|i| SUITE_PADDING + i as u32)),
    ] {
        check_branch_inputs(tools, scratch, padding, alphabet);
    }
}

fn check_branch_inputs(
    tools: &CheckedInputs<'_>,
    scratch: &Scratch,
    padding: u32,
    alphabet: [u32; 16],
) {
    let reply: Vec<_> = (0..64).map(|i| alphabet[(i * i / 3 + i) % 16]).collect();
    let mut scenario = graded_fixture_with_padding(2, 1, padding);
    let mut nodes = scenario.nodes.into_inner();
    let mut choices = nodes[0].options.clone().into_inner();
    choices[0].reply = list(reply.clone());
    nodes[0].options = list(choices);
    scenario.nodes = list(nodes);
    let prompt = scenario.prompt.as_slice().to_vec();
    let choice = [scenario.nodes.as_slice()[0].options.as_slice()[0].token];
    let choice_context = [prompt.as_slice(), &choice].concat();
    let continuation = [choice_context.as_slice(), &reply].concat();
    let mut evidence = SuiteEvidence::default();
    evidence.graded(tools.tokenizer, 0, &scenario, 0, scenario.prompt.as_slice());

    // Archive every recipe row in short pieces, with unrelated text between
    // them. The original source alone lacks the reconstructed branch.
    let mut archived = Vec::new();
    let pieces: Vec<_> = evidence
        .rows
        .iter()
        .map(|(site, range, stop)| {
            let text = &evidence.original.as_bytes()[range.clone()];
            assert!(text.is_ascii());
            let spans = text
                .chunks(8)
                .map(|part| {
                    let start = archived.len();
                    archived.extend_from_slice(part);
                    let end = archived.len();
                    archived.extend_from_slice(b" | archived partition | ");
                    start..end
                })
                .collect::<Vec<_>>();
            (*site, spans, *stop)
        })
        .collect();
    let imported = item(tools.tokenizer, tools.importer, &archived);
    let document: Document = get(
        imported.objects(),
        ObjectKind::Document,
        imported.document().id,
    );
    let sources = document.sources.as_slice();
    let problem = Problem {
        family: document.rendered,
        sources: document.sources.clone(),
        kind: 7,
        body: Body::Graded(nacre_exam::Graded {
            scenarios: list(vec![scenario]),
        }),
    };
    let wire = problem.encode_to_vec();
    let row = behavior(1, sources);
    let variants = [prefixes::Variant {
        id: row.id,
        sources,
    }];
    let mut recipes = suite_recipe(&wire, &variants);
    for (site, spans, exact_stop) in pieces {
        let parts: Vec<_> = spans
            .into_iter()
            .map(|range| prefixes::Span {
                source: sources[0],
                range,
                join: "",
            })
            .collect();
        prefixes::Row {
            site,
            exact_stop,
            render: prefixes::Render::Extract,
            parts: &parts,
        }
        .encode(&mut recipes);
    }
    let original = [row];
    let proposed = [CatalogRecord {
        candidate: Some(FamilyCandidate::Behavior { kind: 7 }),
        ..original[0]
    }];
    let pins = [supplied_suite(wire, &variants, &recipes)];
    let longer = [reply.as_slice(), &[100, 101, 102]].concat();
    let mut scratch_file = scratch.file(&format!("suite-branch-comparison-{padding}"));
    let mut run = |catalog, suites: &[SuiteProblem<'_>], copy: Option<(&[u8], &[u32])>| {
        let streams = [copy.map_or(&[][..], |(_, ids)| ids)];
        let reviewed = review_catalog(
            ReviewInput {
                preimages: imported.objects(),
                catalog,
                other_splits: copy.map_or_else(Vec::new, |(text, ids)| {
                    vec![FamilyRecord {
                        source_tokens: if ids.is_empty() { &[] } else { &streams },
                        ..training(text)
                    }]
                }),
                links: &[],
                suites,
                forms: None,
            },
            tools.tokenizer,
            budget(FAMILY_LIMITS),
            &mut scratch_file,
            &mut scratch.disk(u64::MAX),
            |_, _, _| Ok(()),
        )?;
        let families = reviewed.families().len();
        let problems = if suites.is_empty() {
            Vec::new()
        } else {
            reviewed.problems(suites.to_vec(), LIMITS)?
        };
        Ok((families, problems))
    };
    assert_eq!(
        run(&original[..], &[][..], Some((b"separate archive", &reply)))
            .unwrap()
            .0,
        2
    );
    assert_eq!(run(&proposed, &pins, None).unwrap().1, [problem]);
    for ids in [&prompt, &choice_context, &reply, &continuation] {
        let bytes = format!("\r\n{}\t", tools.tokenizer.decode(ids).unwrap());
        for copy in [
            (bytes.as_bytes(), &[][..]),
            (b"separate archive", ids.as_slice()),
        ] {
            assert!(matches!(
                run(&proposed, &pins, Some(copy)),
                Err(ReviewError::Blocked(FamilyBlock::ExactCopyCheck))
            ));
        }
    }
    println!(
        "graded prompt, choice context, scripted reply and continuation blocked in both channels"
    );
    assert!(matches!(
        run(&proposed, &pins, Some((b"separate archive", &longer))),
        Err(ReviewError::Blocked(FamilyBlock::FamilyOverlap))
    ));
}

fn graded_prefix(row: &nacre_exam::Scenario, wire: &mut Vec<u8>) {
    row.language.encode(wire);
    row.prompt.encode(wire);
    row.state.encode(wire);
    row.unknown.encode(wire);
}

fn check_raw_graded_bounds(tools: &CheckedInputs<'_>, scratch: &Scratch) {
    use nacre_exam::{Cell, Choice, Graded, Node, Scenario};

    let mut work = scratch.file("raw-graded-bounds");
    let mut run = |kind, rows: Vec<Scenario>, raw: Option<Vec<u8>>, expected: Option<Error>| {
        let graded = Graded {
            scenarios: list(rows),
        };
        let mut evidence = SuiteEvidence::default();
        for (index, scenario) in graded.scenarios.as_slice().iter().enumerate() {
            evidence.graded(
                tools.tokenizer,
                index,
                scenario,
                0,
                scenario.prompt.as_slice(),
            );
        }
        let wire = raw.unwrap_or_else(|| graded.encode_to_vec());
        assert_raw_suite(
            check_raw_suite(tools, evidence, 1, kind, wire, &mut work),
            expected,
        );
    };

    for padding in [SUITE_PADDING, MARKER_ID] {
        for count in [0, 1, 2, 255, 256, 257] {
            let row = graded_fixture_with_padding(1, count.min(256), padding);
            let raw = (count == 257).then(|| {
                let mut wire = vec![1];
                row.language.encode(&mut wire);
                list::<_, 257>(vec![padding; count]).encode(&mut wire);
                row.state.encode(&mut wire);
                row.unknown.encode(&mut wire);
                row.nodes.encode(&mut wire);
                wire
            });
            let expected = match count {
                0 => Some(Error::Invalid("suite graded aggregate prefix IDs")),
                257 => Some(codec_limit(count, 256)),
                _ => None,
            };
            run(15, vec![row], raw, expected);
        }
    }

    for count in [0, 1, 2] {
        let mut row = graded_fixture(1, 1);
        row.language = BoundedString::new("x".repeat(count)).unwrap();
        run(
            15,
            vec![row],
            None,
            (count == 0).then_some(Error::Invalid("scenario language/prompt")),
        );
    }
    for count in [1, 2, 3] {
        let mut row = graded_fixture(1, 1);
        let mut choices = row.nodes.as_slice()[0].options.clone().into_inner();
        choices.push(Choice {
            token: 34,
            ..choices[1].clone()
        });
        choices.truncate(count);
        row.nodes = list(vec![Node {
            options: list(choices),
        }]);
        run(
            15,
            vec![row],
            None,
            (count == 1).then_some(Error::Invalid("graded choice count")),
        );
    }

    run(
        6,
        vec![graded_fixture(1, 1)],
        Some(vec![0; 32]),
        Some(Error::Invalid("catalog suite variants or kind")),
    );
    run(7, vec![graded_fixture(3, 1)], None, None);
    run(
        8,
        vec![graded_fixture(1, 1), graded_fixture(1, 2)],
        None,
        None,
    );
    run(15, vec![graded_fixture(1, 1)], None, None);
    let mut known = graded_fixture(1, 1);
    known.unknown = Some(33);
    let mut unknown = known.clone();
    let mut nodes = unknown.nodes.into_inner();
    let mut options = nodes[0].options.clone().into_inner();
    let (a, b) = options.split_at_mut(1);
    std::mem::swap(&mut a[0].action, &mut b[0].action);
    nodes[0].options = list(options);
    unknown.nodes = list(nodes);
    run(16, vec![known, unknown], None, None);
    // At the upper kind transition the decoder requires a guard check tag.
    run(
        17,
        vec![graded_fixture(1, 1)],
        Some(vec![0, 1, 1]),
        Some(nacre_codec::Error::InvalidValue("guard check selector").into()),
    );

    for padding in [SUITE_PADDING, MARKER_ID] {
        for total in [255, 256, 257] {
            // Root 125, child 127, and the second recovery scenario 3/4/5.
            let first = graded_fixture_with_padding(2, 125, padding);
            let mut second = graded_fixture_with_padding(1, total - 252, padding);
            second.state = first.state.clone();
            let mut nodes = second.nodes.into_inner();
            let mut options = nodes[0].options.clone().into_inner();
            options[0].action.assign = list(vec![Cell { index: 0, value: 2 }]);
            nodes[0].options = list(options);
            second.nodes = list(nodes);
            run(
                9,
                vec![first, second],
                None,
                (total > 256).then_some(Error::Invalid("suite graded aggregate prefix IDs")),
            );
        }
        for depth in [3, 4, 5] {
            run(
                7,
                vec![graded_fixture_with_padding(depth, 1, padding)],
                None,
                (depth > 4).then_some(Error::Invalid("suite graded tree shape")),
            );
        }
    }
    for count in [0, 1, 2, 31, 32, 33] {
        let mut row = graded_fixture(1, 1);
        let mut goal = vec![0; count];
        if let Some(first) = goal.first_mut() {
            *first = 1;
        }
        row.state.protected = 0;
        row.state.initial = list(vec![0; count.min(32)]);
        row.state.goal = list(goal[..count.min(32)].to_vec());
        let raw = (count == 33).then(|| {
            let mut wire = vec![1];
            row.language.encode(&mut wire);
            row.prompt.encode(&mut wire);
            list::<_, 33>(vec![0i32; count]).encode(&mut wire);
            list::<_, 33>(goal).encode(&mut wire);
            0u32.encode(&mut wire);
            row.unknown.encode(&mut wire);
            row.nodes.encode(&mut wire);
            wire
        });
        let expected = match count {
            0 => Some(Error::Invalid("state cell count")),
            33 => Some(codec_limit(count, 32)),
            _ => None,
        };
        run(15, vec![row], raw, expected);
    }

    for count in [31, 32, 33] {
        for assignments in [false, true] {
            let mut row = graded_fixture(1, 1);
            row.state.initial = list(vec![0; 32]);
            row.state.goal = list(vec![1; 32]);
            row.state.protected = 0;
            let cells = |value| {
                (0..count)
                    .map(|index| Cell {
                        index: index as u8,
                        value,
                    })
                    .collect::<Vec<_>>()
            };
            let mut nodes = row.nodes.clone().into_inner();
            let mut choices = nodes[0].options.clone().into_inner();
            choices[0].action.require =
                list(cells(0)[..if assignments { 1 } else { count.min(32) }].to_vec());
            choices[0].action.assign = list(
                (0..if assignments { count.min(32) } else { 32 })
                    .map(|index| Cell {
                        index: index as u8,
                        value: 1,
                    })
                    .collect(),
            );
            // With 31 assignments, keep the final cell at its initial value.
            if assignments && count == 31 {
                let mut goal = row.state.goal.into_inner();
                goal[31] = 0;
                row.state.goal = list(goal);
            }
            nodes[0].options = list(choices.clone());
            row.nodes = list(nodes);
            let raw = (count == 33).then(|| {
                let mut wire = vec![1];
                graded_prefix(&row, &mut wire);
                wire.extend([1, 2]);
                let good = &choices[0];
                good.token.encode(&mut wire);
                if assignments {
                    good.action.require.encode(&mut wire);
                    list::<_, 33>(cells(1)).encode(&mut wire);
                } else {
                    list::<_, 33>(cells(0)).encode(&mut wire);
                    good.action.assign.encode(&mut wire);
                }
                good.action.forbidden.encode(&mut wire);
                good.next.encode(&mut wire);
                good.reply.encode(&mut wire);
                choices[1].encode(&mut wire);
                wire
            });
            run(
                15,
                vec![row],
                raw,
                (count > 32).then_some(codec_limit(count, 32)),
            );
        }

        let mut row = graded_fixture(1, 1);
        let mut choices = row.nodes.as_slice()[0].options.clone().into_inner();
        let bad = choices[1].clone();
        choices.extend((2..count).map(|index| Choice {
            token: 32 + index as u32,
            ..bad.clone()
        }));
        row.nodes = list(vec![Node {
            options: list(choices[..count.min(32)].to_vec()),
        }]);
        let raw = (count == 33).then(|| {
            let mut wire = vec![1];
            graded_prefix(&row, &mut wire);
            1u8.encode(&mut wire);
            list::<_, 33>(choices).encode(&mut wire);
            wire
        });
        run(
            15,
            vec![row],
            raw,
            (count > 32).then_some(codec_limit(count, 32)),
        );

        for padding in [SUITE_PADDING, MARKER_ID] {
            let mut first = graded_fixture_with_padding(1, 1, padding);
            let mut nodes = first.nodes.clone().into_inner();
            let mut choices = nodes[0].options.clone().into_inner();
            let pass = choices[0].clone();
            choices.pop();
            let mut follow = pass;
            follow.action.assign = list(vec![]);
            follow.reply = list(vec![padding]);
            nodes.extend((1..count).map(|_| {
                let mut child = graded_fixture_with_padding(1, 1, padding)
                    .nodes
                    .into_inner()
                    .remove(0);
                let mut choices = child.options.into_inner();
                choices[0].action.forbidden = true;
                child.options = list(choices);
                child
            }));
            choices.extend((1..count.min(32)).map(|child| Choice {
                token: 32 + child as u32,
                next: child as u8,
                ..follow.clone()
            }));
            nodes[0].options = list(choices);
            first.nodes = list(nodes[..count.min(32)].to_vec());
            let second = graded_fixture_with_padding(1, 1, padding);
            let raw = (count == 33).then(|| {
                let mut wire = vec![2];
                graded_prefix(&first, &mut wire);
                list::<_, 33>(nodes).encode(&mut wire);
                second.encode(&mut wire);
                wire
            });
            run(
                9,
                vec![first, second],
                raw,
                (count > 32).then_some(codec_limit(count, 32)),
            );

            let mut row = graded_fixture_with_padding(1, 1, padding);
            let language = "x".repeat(count);
            row.language = BoundedString::new(language[..count.min(32)].to_owned()).unwrap();
            let raw = (count == 33).then(|| {
                let mut wire = vec![1];
                field(&mut wire, language.as_bytes());
                row.prompt.encode(&mut wire);
                row.state.encode(&mut wire);
                row.unknown.encode(&mut wire);
                row.nodes.encode(&mut wire);
                wire
            });
            run(
                15,
                vec![row],
                raw,
                (count > 32).then_some(codec_limit(count, 32)),
            );
        }
    }
}

#[test]
fn pilot_catalog_checked_transforms() {
    let directory = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
        .map_or_else(|| repo().join(".local/inputs/tokenizer"), PathBuf::from);
    let tokenizer = Tokenizer::load(&directory).unwrap();
    let importer = Importer::load(&directory).unwrap();
    let scratch = Scratch::new();
    let tools = CheckedInputs {
        scratch: &scratch,
        tokenizer: &tokenizer,
        importer: &importer,
    };
    check_cold_forms(&tools, &scratch);
    check_raw_form_bounds(&tools, &scratch);
    check_raw_source_fields(&tools, &scratch);
    check_large_raw_streams(&tools, &scratch);
    check_raw_dialogue_bounds(&tools, &scratch);
    check_form_meters(&tools, &scratch);
    check_family_scratch(&tools, &scratch);
    check_scratch_overlap(&tools, &scratch);
    check_shared_rendering(&tools, &scratch);
    check_raw_suite_bounds(&tools, &scratch);
    check_raw_guard_fields(&tools, &scratch);
    check_reviewed_loss(&tokenizer, &importer, &scratch);
    check_copy_and_binding(&tokenizer, &importer, &scratch);
    check_training_stream(&tokenizer, &importer, &scratch);
    let (_, _, fixtures) = nt1();
    check_raw_graded_bounds(&tools, &scratch);
    check_branch_comparison(&tools, &scratch);
    check_reviewed_build(&tokenizer, &importer, &scratch, &fixtures);
}

#[test]
fn pilot_catalog_sorted_roots() {
    let directory = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
        .map_or_else(|| repo().join(".local/inputs/tokenizer"), PathBuf::from);
    let bundle = TokenizerBundle::pinned().unwrap();
    for artifact in ARTIFACTS {
        bundle
            .verify_file(&directory, artifact.sha256)
            .unwrap_or_else(|error| panic!("{}: {error}", directory.join(artifact.name).display()));
    }
    let tokenizer = Tokenizer::load(&directory).unwrap();
    let importer = Importer::load(&directory).unwrap();
    let scratch = Scratch::new();
    check_reviewed_loss(&tokenizer, &importer, &scratch);
    check_copy_and_binding(&tokenizer, &importer, &scratch);
    check_training_stream(&tokenizer, &importer, &scratch);
    check_review_limits(&tokenizer, &importer, &scratch);
    check_shard_boundary();
    check_nt1();
}

#[test]
fn extracted_text_comparison_table() {
    use std::collections::BTreeMap;

    use prefixes::{ComparisonKind, Origin, Render, Site::*};

    #[derive(Debug, PartialEq, Eq)]
    enum Review {
        Clear,
        Exact,
        Family,
    }

    let path = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tokenizer = Tokenizer::load(&path).unwrap();
    let importer = Importer::load(&path).unwrap();
    let scratch = Scratch::new();
    let mut file = scratch.file("extracted-text-table");
    let fixtures = nt1().2;
    let mut kinds = std::collections::BTreeSet::new();
    let mut origins = std::collections::BTreeSet::new();
    for kind in 7..=24 {
        let fixture = fixtures.iter().find(|one| one.kind == kind).unwrap();
        let (mut body, mut evidence) = profile0_suite(&tokenizer, fixture, usize::from(kind));
        // Add independent scripted material and choice forms to one graded tree.
        let mut overrides = BTreeMap::new();
        let mut symbolic = BTreeMap::<u32, &str>::new();
        if kind == 7
            && let Body::Graded(graded) = &mut body
        {
            use nacre_exam::{Action, Choice as OptionNode, Node};
            let mut scenario = graded_fixture(3, 1);
            let root = r#"{"messages":[{"role":"user","content":"Choose a destination for the damaged container after reviewing all the cargo records."}],"add_generation_prompt":true}"#;
            let continuation = r#"{"messages":[{"role":"user","content":"think<think>think"}],"add_generation_prompt":true}"#;
            let long_reply = "Maple Grove, 17. Orange cat, 82. Blue box, 93. Red scarf, 12.";
            let (rendered_root, root_ids) = tokenizer
                .render_and_encode_chat_json(root.as_bytes())
                .unwrap();
            let (rendered_reply, reply_ids) = tokenizer
                .render_and_encode_chat_json(continuation.as_bytes())
                .unwrap();
            scenario.prompt = list(root_ids.clone());
            let mut nodes = scenario.nodes.into_inner();
            let mut options = nodes[0].options.clone().into_inner();
            options[0].reply = list(tokenizer.encode(long_reply).unwrap());
            options[1].reply = list(reply_ids);
            options[1].next = 3;
            options[1].action.forbidden = false;
            let decoded = tokenizer.encode("cancel").unwrap();
            assert_eq!(decoded.len(), 1);
            for (token, label) in [
                (decoded[0], None),
                (
                    nacre_text::DECODED_VOCAB_SIZE,
                    Some("freight adjustment action"),
                ),
                (
                    nacre_text::DECODED_VOCAB_SIZE + 1,
                    Some("reviewed shared label"),
                ),
            ] {
                options.push(OptionNode {
                    token,
                    next: u8::MAX,
                    reply: list(vec![]),
                    action: Action {
                        require: list(vec![]),
                        assign: list(vec![]),
                        forbidden: true,
                    },
                });
                if let Some(label) = label {
                    symbolic.insert(token, label);
                }
            }
            nodes[0].options = list(options);
            let mut selected = nodes[1].options.clone().into_inner();
            selected[0].reply = list(tokenizer.encode(
                "Record the third brass tag from the storage wagon after the freight inspector signs the manifest."
            ).unwrap());
            nodes[1].options = list(selected);
            nodes.push(Node {
                options: nodes[2].options.clone(),
            });
            scenario.nodes = list(nodes);
            let mut archive = SuiteEvidence::default();
            let mut histories = BTreeMap::from([(0, root_ids.clone())]);
            let graph = scenario.nodes.as_slice();
            // The archive uses depth-first order, including the losing branch.
            let order = [
                (0, 0),
                (1, 0),
                (2, 0),
                (2, 1),
                (1, 1),
                (0, 1),
                (3, 0),
                (3, 1),
                (0, 2),
                (0, 3),
                (0, 4),
            ];
            for (node, ordinal) in order {
                let history: &Vec<u32> = &histories[&node];
                if ordinal == 0 {
                    archive.ids(&tokenizer, GradedPrefix(0, node), history, None);
                }
                let choice = &graph[node].options.as_slice()[ordinal];
                let site = Choice(0, node, ordinal);
                if let Some(label) = symbolic.get(&choice.token) {
                    let start = archive.original.len();
                    archive.original.push_str(label);
                    archive
                        .rows
                        .push((site, start..archive.original.len(), None));
                    overrides.insert(
                        site,
                        (
                            *label,
                            if ordinal == 4 {
                                Render::GenericSyntax {
                                    reason: "Shared routing marker approved for this fixture.",
                                }
                            } else {
                                Render::ChoiceLabel
                            },
                        ),
                    );
                } else {
                    archive.ids(&tokenizer, site, &[choice.token], None);
                }
                if choice.next != u8::MAX {
                    let reply = choice.reply.as_slice();
                    archive.ids(&tokenizer, GradedReply(0, node, ordinal), reply, None);
                    let child = [history.as_slice(), &[choice.token], reply].concat();
                    histories.insert(usize::from(choice.next), child);
                }
            }
            overrides.insert(
                GradedPrefix(0, 0),
                (
                    root,
                    Render::Dialogue {
                        form: prefixes::ChatForm::Whole,
                        bytes: rendered_root.len(),
                        close_thinking: false,
                    },
                ),
            );
            overrides.insert(
                GradedReply(0, 0, 1),
                (
                    continuation,
                    Render::Dialogue {
                        form: prefixes::ChatForm::Whole,
                        bytes: rendered_reply.len(),
                        close_thinking: false,
                    },
                ),
            );
            graded.scenarios = list(vec![scenario]);
            evidence = archive;
        }

        if kind == 15
            && let Body::Graded(graded) = &mut body
        {
            let input = r#"{"messages":[{"role":"assistant","reasoning_content":"reconcile crates","content":"Checking","tool_calls":[{"function":{"name":"book_flight","arguments":{"city":"Bergen"}}}]},{"role":"tool","content":"Manifest recorded."}],"tools":[{"type":"function","function":{"name":"book_flight","description":"Find departures from the northern terminal"}}],"add_generation_prompt":true}"#;
            let (rendered, ids) = tokenizer
                .render_and_encode_chat_json(input.as_bytes())
                .unwrap();
            let mut scenario = graded_fixture(1, 1);
            scenario.prompt = list(ids);
            evidence = SuiteEvidence::default();
            evidence.graded(&tokenizer, 0, &scenario, 0, scenario.prompt.as_slice());
            overrides.insert(
                GradedPrefix(0, 0),
                (
                    input,
                    Render::Dialogue {
                        form: prefixes::ChatForm::Whole,
                        bytes: rendered.len(),
                        close_thinking: false,
                    },
                ),
            );
            graded.scenarios = list(vec![scenario]);
        }

        if let Body::Guard(guard) = &mut body
            && let Check::Tool(task) = &mut guard.check
        {
            let mut turns = task.turns.clone().into_inner();
            let mut edges = turns[0].edges.clone().into_inner();
            match kind {
                19 => {
                    let edge = &mut edges[0];
                    edge.call.args = list(vec![nacre_exam::Field {
                        key: BoundedString::new("package_count".into()).unwrap(),
                        value: nacre_exam::Value::Integer(1_234_567_890),
                    }]);
                    let text = format!(
                        "<tool_call>{}<arg_key>package_count</arg_key><arg_value>1234567890</arg_value></tool_call><|observation|>",
                        edge.call.name.as_str()
                    );
                    edge.reference.output = list(tokenizer.encode(&text).unwrap());
                }
                20 => {
                    let frame = [
                        &[nacre_text::RESPONSE_OPEN, nacre_text::RESPONSE_CLOSE][..],
                        &nacre_text::GUARD_SUFFIX,
                    ]
                    .concat();
                    edges
                        .iter_mut()
                        .find(|edge| edge.next != u8::MAX)
                        .unwrap()
                        .reply = list(frame);
                }
                _ => unreachable!(),
            }
            turns[0].edges = list(edges);
            task.turns = list(turns);
            evidence = SuiteEvidence::default();
            evidence.tool(&tokenizer, task, 0, guard.prompt.as_slice());
        }

        let mut archive = String::new();
        let pieces = evidence
            .rows
            .iter()
            .map(|(site, extent, stop)| {
                let (text, render) = overrides
                    .get(site)
                    .copied()
                    .unwrap_or((&evidence.original[extent.clone()], Render::Extract));
                let start = archive.len();
                let mut spans = Vec::new();
                for chunk in text.as_bytes().chunks(4) {
                    let offset = archive.len();
                    archive.push_str(std::str::from_utf8(chunk).unwrap());
                    spans.push(offset..archive.len());
                    archive.push_str(" ~~ partition ~~ ");
                }
                if spans.is_empty() {
                    spans.push(start..start);
                }
                (*site, spans, *stop, render)
            })
            .collect::<Vec<_>>();
        let imported = item(&tokenizer, &importer, archive.as_bytes());
        let document: Document = get(
            imported.objects(),
            ObjectKind::Document,
            imported.document().id,
        );
        let sources = document.sources.as_slice();
        let problem = Problem {
            kind,
            body,
            family: document.rendered,
            sources: document.sources.clone(),
        };
        prefixes::stage_one(&tokenizer, &problem).unwrap();
        let rows = [CatalogRecord {
            candidate: Some(FamilyCandidate::Behavior { kind }),
            ..behavior(1, sources)
        }];
        let wire = problem.encode_to_vec();
        let variants = [prefixes::Variant {
            id: rows[0].id,
            sources,
        }];
        let mut recipe = suite_recipe(&wire, &variants);
        for (site, spans, exact_stop, render) in pieces {
            let parts = spans
                .into_iter()
                .map(|range| prefixes::Span {
                    source: sources[0],
                    range,
                    join: "",
                })
                .collect::<Vec<_>>();
            prefixes::Row {
                site,
                parts: &parts,
                render,
                exact_stop,
            }
            .encode(&mut recipe);
        }
        let pins = [supplied_suite(wire, &variants, &recipe)];
        let mut verify = |text: &[u8], ids: &[u32]| {
            let token_streams = [ids];
            let mut train = training(text);
            if !ids.is_empty() {
                train.source_tokens = &token_streams;
            }
            match review_catalog(
                ReviewInput {
                    preimages: imported.objects(),
                    suites: &pins,
                    forms: None,
                    catalog: &rows,
                    other_splits: vec![train],
                    links: &[],
                },
                &tokenizer,
                budget(FAMILY_LIMITS),
                &mut file,
                &mut scratch.disk(u64::MAX),
                |_, _, _| Ok(()),
            ) {
                Ok(reviewed) => {
                    assert_eq!(
                        reviewed.problems(pins.to_vec(), LIMITS).unwrap(),
                        std::slice::from_ref(&problem)
                    );
                    Review::Clear
                }
                Err(ReviewError::Blocked(FamilyBlock::ExactCopyCheck)) => Review::Exact,
                Err(ReviewError::Blocked(FamilyBlock::FamilyOverlap)) => Review::Family,
                Err(error) => panic!("kind {kind}: {error:?}"),
            }
        };
        assert_eq!(verify(b"separate archive", &[]), Review::Clear);

        if kind == 7 {
            let mut list = Vec::new();
            build::suite_exemptions(
                &tokenizer,
                imported.objects(),
                &pins[0],
                &mut { LIMITS },
                ([17; 32], &mut list),
            )
            .unwrap();
            assert!(
                list.iter()
                    .any(|entry| entry.text == "A" && entry.reason == "decoded fixed selector")
            );
            assert!(
                list.iter()
                    .any(|entry| entry.text == "reviewed shared label"
                        && entry.reason == "Shared routing marker approved for this fixture.")
            );
            assert!(!list.iter().any(|entry| matches!(
                entry.text.as_str(),
                "cancel" | "freight adjustment action"
            )));
        }
        let mut entries = Vec::new();
        prefixes::compare(
            &tokenizer,
            imported.objects(),
            pins[0].wire.as_slice(),
            pins[0].review,
            &mut prefixes::Budget {
                visits: usize::MAX,
                bytes: usize::MAX,
                ids: usize::MAX,
                retained: usize::MAX,
            },
            &mut entries,
        )
        .unwrap();
        let mut tested = std::collections::BTreeSet::new();
        for entry in &entries {
            kinds.insert(entry.kind);
            origins.insert((entry.origin, entry.context.is_some()));
            let substantive_context = entry.context.is_some_and(|context| {
                let mut prior = entries
                    .iter()
                    .filter(|prior| {
                        entry.rendered.get(..context.bytes) == Some(prior.rendered.as_str())
                            && entry.rendered_ids.get(..context.ids)
                                == Some(prior.rendered_ids.as_slice())
                    })
                    .peekable();
                assert!(prior.peek().is_some());
                prior.any(prefixes::Comparison::checks_exact)
            });
            if let Some(child) = entry.child {
                assert!(matches!(child, GradedPrefix(_, 1..) | GuardPrompt(1..)));
                assert!(entry.context.is_some());
            }
            if let Some(ending) = entry.ending {
                assert_eq!(entry.rendered_ids.last(), Some(&ending));
            }
            let exact = entry.origin == Origin::Substance || substantive_context;
            assert_eq!(entry.checks_exact(), exact);
            let expected = || if exact { Review::Exact } else { Review::Clear };
            let label = (entry.site, entry.kind, entry.origin, entry.context);
            let text = &entry.rendered;
            let ids = &entry.rendered_ids;
            if !text.trim().is_empty() && tested.insert((text.as_bytes(), &[][..])) {
                assert_eq!(
                    verify(format!("\r\n{text}\t").as_bytes(), &[]),
                    expected(),
                    "{kind} {label:?} bytes {text:?}"
                );
            }
            if !ids.is_empty() && tested.insert((&[][..], ids.as_slice())) {
                let indexed = entries.iter().any(|entry| entry.exact_ids() == ids);
                assert_eq!(
                    verify(b"separate archive", ids),
                    if indexed {
                        Review::Exact
                    } else {
                        Review::Clear
                    },
                    "{kind} {label:?} IDs {text:?}"
                );
            }
            if !entry.shingle_ids().is_empty() {
                assert_eq!(entry.origin, Origin::Substance);
                assert!(entry.context.is_none() && entry.ending.is_none());
                assert!(entry.shingle_ids().len() >= 13);
                // Append enough independent text that the whole stream cannot
                // be exact. Its original 13-ID windows remain present.
                if entry.kind != ComparisonKind::RawDialogue {
                    let longer =
                        [ids.as_slice(), &[nacre_text::GMASK, nacre_text::SOP, 12]].concat();
                    assert_eq!(
                        verify(b"separate archive", &longer),
                        Review::Family,
                        "{kind} {label:?} shingles"
                    );
                }
            }
        }
        if kind == 15 {
            for template in ["{function-name}", "{arg-key-1}", "{arg-value-2}"] {
                assert_eq!(verify(template.as_bytes(), &[]), Review::Clear);
                assert_eq!(
                    verify(b"separate archive", &tokenizer.encode(template).unwrap()),
                    Review::Clear
                );
            }
        }
        if kind == 7 {
            let reply = entries
                .iter()
                .filter(|entry| entry.site == GradedReply(0, 0, 1))
                .collect::<Vec<_>>();
            assert!(
                reply
                    .iter()
                    .any(|entry| entry.kind == ComparisonKind::Message
                        && entry.rendered == "think<think>think")
            );
            assert!(reply.iter().any(
                |entry| entry.context.is_some() && entry.rendered.contains("think<think>think")
            ));
        }
        if kind == 19 {
            let mut prompt = tokenizer.encode("Summarize the garden register").unwrap();
            prompt.extend_from_slice(&nacre_text::GUARD_SUFFIX);
            let prompt_text = tokenizer.decode(&prompt).unwrap();
            for entry in entries.iter().filter(|entry| {
                matches!(
                    entry.kind,
                    ComparisonKind::CallName
                        | ComparisonKind::ArgumentKey
                        | ComparisonKind::ArgumentValue
                )
            }) {
                for (answer, is_copy) in [
                    (entry.rendered.as_str(), true),
                    ("unrelated stonework", false),
                ] {
                    let answer_ids = tokenizer.encode(answer).unwrap();
                    let mut archive = format!("{prompt_text}\nReviewed index and observations.\n");
                    let answer_start = archive.len();
                    archive.push_str(answer);
                    archive.push_str(&tokenizer.decode(&[nacre_text::END_OF_TEXT]).unwrap());
                    let original = item(&tokenizer, &importer, archive.as_bytes());
                    let document: Document = get(
                        original.objects(),
                        ObjectKind::Document,
                        original.document().id,
                    );
                    let problem = Problem {
                        family: document.rendered,
                        kind: 21,
                        sources: document.sources,
                        body: Body::Guard(nacre_exam::Guard {
                            prompt: list(prompt.clone()),
                            minimum: 1,
                            check: Check::Exact(SortedSet::new(vec![list(answer_ids)]).unwrap()),
                        }),
                    };
                    let answer_row = CatalogRecord {
                        candidate: Some(FamilyCandidate::Behavior { kind: 21 }),
                        ..behavior(2, problem.sources.as_slice())
                    };
                    let variant = [prefixes::Variant {
                        id: answer_row.id,
                        sources: answer_row.sources,
                    }];
                    let wire = problem.encode_to_vec();
                    let mut recipe = suite_recipe(&wire, &variant);
                    suite_row(
                        GuardPrompt(0),
                        variant[0].sources[0],
                        0..prompt_text.len(),
                        None,
                        Render::Extract,
                        &mut recipe,
                    );
                    suite_row(
                        Exact(0),
                        variant[0].sources[0],
                        answer_start..archive.len(),
                        Some(nacre_text::END_OF_TEXT),
                        Render::Extract,
                        &mut recipe,
                    );
                    let both = [pins[0].clone(), supplied_suite(wire, &variant, &recipe)];
                    let mut objects = imported.objects().clone();
                    objects.extend(original.objects().clone());
                    let pair = [CatalogRecord { ..rows[0] }, answer_row];
                    let result = review_catalog(
                        ReviewInput {
                            preimages: &objects,
                            catalog: &pair,
                            other_splits: vec![],
                            links: &[],
                            forms: None,
                            suites: &both,
                        },
                        &tokenizer,
                        budget(FAMILY_LIMITS),
                        &mut file,
                        &mut scratch.disk(u64::MAX),
                        |_, _, _| Ok(()),
                    );
                    if is_copy {
                        assert!(
                            matches!(
                                result,
                                Err(ReviewError::Blocked(FamilyBlock::ExactCopyCheck))
                            ),
                            "{answer:?}"
                        );
                    } else {
                        assert_eq!(
                            result
                                .unwrap()
                                .problems(both.to_vec(), LIMITS)
                                .unwrap()
                                .len(),
                            2
                        );
                    }
                }
            }
        }
    }
    use ComparisonKind as K;
    assert_eq!(
        kinds,
        [
            K::Stream,
            K::Choice,
            K::RawChoiceLabel,
            K::RawDialogue,
            K::MessageFrame,
            K::Message,
            K::Call,
            K::StoppedCall,
            K::Response,
            K::Reasoning,
            K::ToolDefinition,
            K::CallName,
            K::ArgumentKey,
            K::ArgumentValue,
            K::ReplyPayload,
            K::Frame,
            K::Instruction
        ]
        .into_iter()
        .collect()
    );
    assert_eq!(
        origins,
        [
            (Origin::Substance, false),
            (Origin::Substance, true),
            (Origin::Frame, false),
            (Origin::Frame, true),
            (Origin::Instruction, false),
        ]
        .into_iter()
        .collect()
    );
}

#[test]
fn dialogue_fields_preserve_literal_frames_in_small_trees() {
    check_dialogue_trees(false);
}

#[test]
fn whole_scalar_dialogue_trees_compare_committed_child_ids() {
    check_dialogue_trees(true);
}

fn check_dialogue_trees(whole_scalar: bool) {
    use prefixes::{
        ChatForm, ComparisonForm, ComparisonKind as Kind, ExtentTokens, Origin, Render, Site,
    };
    use serde_json::json;

    const HEADER: &str = "[gMASK]<sop><|system|>Reasoning Effort: Max";
    const USER: &str = "<|user|>";
    const GENERATION: &str = "<|assistant|><think>";
    const ASSISTANT: &str = "<|assistant|><think></think>";
    const CALL_OPEN: &str = "<tool_call>";
    const CALL_CLOSE: &str = "</tool_call>";

    struct Turn {
        input: String,
        rendered: String,
        blocks: [String; 2],
        call: Option<String>,
    }

    let path = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tokenizer = Tokenizer::load(&path).unwrap();
    let importer = Importer::load(&path).unwrap();
    let scratch = Scratch::new();
    let mut scratch_file = scratch.file("dialogue-fields");
    let fragments = [
        "think",
        "/think",
        "|user|",
        "<>",
        "think<think>think",
        "<|user|>",
        "<arg_key>",
    ];
    let mut state = 0xc07d_63be_1b02_429fu64;
    let mut random = || {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        (state >> 32) as usize
    };
    for trial in 0..if whole_scalar { 4 } else { 24 } {
        let kind = if trial % 2 == 0 { 7 } else { 9 };
        let depth = if kind == 7 { 3 + random() % 2 } else { 2 };
        let count = if kind == 7 { 1 } else { 2 };
        let cases = [0, 1].map(|case| {
            let mut chats = std::collections::BTreeMap::new();
            let mut evidence = SuiteEvidence::default();
            let scenarios = (0..count)
                .map(|scenario_index| {
                    let mut scenario = graded_fixture(depth, 1);
                    let mut nodes = scenario.nodes.into_inner();
                    if kind == 7 {
                        // A second continuing root option leads to a losing leaf.
                        let mut options = nodes[0].options.clone().into_inner();
                        options[1].action.forbidden = false;
                        options[1].next = depth as u8;
                        nodes[0].options = list(options);
                        let mut branch = nodes[depth - 1].clone();
                        let mut options = branch.options.into_inner();
                        options[0].action.forbidden = true;
                        branch.options = list(options);
                        nodes.push(branch);
                    }
                    let mut dialogue = |site, block: String| {
                        let root = matches!(site, Site::GradedPrefix(..));
                        let header = if root || whole_scalar { HEADER } else { "" };
                        let blocks = [block, format!(" separate cargo {trial}{case}")];
                        let content = if whole_scalar { json!(blocks.concat()) } else { json!(blocks) };
                        let mut messages = vec![json!({"role":"user","content":content})];
                        let mut rendered = format!("{header}{USER}{}", blocks.concat());
                        let call = (root && !whole_scalar).then(|| format!("Inspect{trial}{case}{scenario_index}"));
                        if let Some(name) = &call {
                            messages.push(json!({"role":"assistant","tool_calls":[{"name": name, "arguments":{}}]}));
                            use std::fmt::Write as _;
                            write!(rendered, "{ASSISTANT}{CALL_OPEN}{name}{CALL_CLOSE}").unwrap();
                        }
                        rendered.push_str(GENERATION);
                        let ids = tokenizer.encode(&rendered).unwrap();
                        let input = json!({"messages": messages, "add_generation_prompt":true}).to_string();
                        chats.insert(site, Turn { input, rendered, blocks, call });
                        list(ids)
                    };
                    scenario.prompt = dialogue(
                        Site::GradedPrefix(scenario_index, 0),
                        format!(
                            "{} {trial}{case}{scenario_index}",
                            fragments[random() % fragments.len()]
                        ),
                    );
                    for (node, options) in nodes.iter_mut().enumerate() {
                        let mut choices = options.options.clone().into_inner();
                        for (ordinal, choice) in choices.iter_mut().enumerate() {
                            if choice.next != u8::MAX {
                                choice.reply = dialogue(
                                    Site::GradedReply(scenario_index, node, ordinal),
                                    format!(
                                        "{} {trial}{case}{scenario_index}{node}{ordinal}",
                                        fragments[random() % fragments.len()]
                                    ),
                                );
                            }
                        }
                        options.options = list(choices);
                    }
                    scenario.nodes = list(nodes);
                    evidence.graded(
                        &tokenizer,
                        scenario_index,
                        &scenario,
                        0,
                        scenario.prompt.as_slice(),
                    );
                    scenario
                })
                .collect::<Vec<_>>();
            let mut original = String::new();
            for (site, extent, _) in &mut evidence.rows {
                let input = chats
                    .get(site)
                    .map_or(&evidence.original[extent.clone()], |chat| &chat.input);
                let start = original.len();
                original.push_str(input);
                *extent = start..original.len();
                use std::fmt::Write as _;
                write!(&mut original, " | {:08x} | ", random()).unwrap();
            }
            evidence.original = original;
            let archive = item(&tokenizer, &importer, evidence.original.as_bytes());
            let document: Document = get(
                archive.objects(),
                ObjectKind::Document,
                archive.document().id,
            );
            let problem = Problem {
                kind,
                family: document.rendered,
                sources: document.sources,
                body: Body::Graded(nacre_exam::Graded {
                    scenarios: list(scenarios),
                }),
            };
            prefixes::stage_one(&tokenizer, &problem)
                .unwrap_or_else(|error| panic!("trial {trial}: {error:?}"));
            (chats, evidence, archive, problem)
        });
        let rows = [
            behavior(1, cases[0].3.sources.as_slice()),
            behavior(2, cases[1].3.sources.as_slice()),
        ]
        .map(|row| CatalogRecord {
            candidate: Some(FamilyCandidate::Behavior { kind }),
            ..row
        });
        let variants = rows.each_ref().map(|row| {
            [prefixes::Variant {
                id: row.id,
                sources: row.sources,
            }]
        });
        let recipes = [0, 1].map(|index| {
            let (chats, evidence, _, problem) = &cases[index];
            let mut recipe = suite_recipe(&problem.encode_to_vec(), &variants[index]);
            for (site, extent, stop) in &evidence.rows {
                let render = chats
                    .get(site)
                    .map_or(Render::Extract, |chat| Render::Dialogue {
                        form: if whole_scalar || matches!(site, Site::GradedPrefix(..)) {
                            ChatForm::Whole
                        } else {
                            ChatForm::Continuation
                        },
                        bytes: chat.rendered.len(),
                        close_thinking: false,
                    });
                suite_row(
                    *site,
                    problem.sources.as_slice()[0],
                    extent.clone(),
                    *stop,
                    render,
                    &mut recipe,
                );
            }
            recipe
        });
        let suites = [0, 1].map(|index| {
            supplied_suite(
                cases[index].3.encode_to_vec(),
                &variants[index],
                &recipes[index],
            )
        });
        let mut objects = cases[0].2.objects().clone();
        objects.extend(cases[1].2.objects().clone());
        let comparisons = suites.each_ref().map(|suite| {
            let mut entries = Vec::new();
            prefixes::compare(
                &tokenizer,
                &objects,
                &suite.wire,
                suite.review,
                &mut prefixes::Budget {
                    visits: usize::MAX,
                    bytes: usize::MAX,
                    ids: usize::MAX,
                    retained: usize::MAX,
                },
                &mut entries,
            )
            .unwrap();
            entries
        });
        // Derive ranges and comparison decisions from each authored turn.
        for (index, entries) in comparisons.iter().enumerate() {
            let mut actual = entries.iter().filter(|entry| entry.extent.is_some());
            for (site, _, _) in &cases[index].1.rows {
                let Some(turn) = cases[index].0.get(site) else {
                    continue;
                };
                let head = if whole_scalar || turn.call.is_some() {
                    HEADER.len()
                } else {
                    0
                };
                let start = head + USER.len();
                let middle = start + turn.blocks[0].len();
                let end = middle + turn.blocks[1].len();
                let mut expected = Vec::new();
                if head != 0 {
                    expected.push((Kind::Instruction, Origin::Instruction, None, 0..head));
                }
                let message = expected.len();
                expected.extend([
                    (Kind::MessageFrame, Origin::Substance, None, head..end),
                    (Kind::Frame, Origin::Frame, Some(message), head..start),
                    (Kind::Message, Origin::Substance, Some(message), start..end),
                ]);
                if !whole_scalar {
                    expected.extend([
                        (
                            Kind::ContentBlock,
                            Origin::Substance,
                            Some(message + 2),
                            start..middle,
                        ),
                        (
                            Kind::ContentBlock,
                            Origin::Substance,
                            Some(message + 2),
                            middle..end,
                        ),
                    ]);
                }
                let tail = turn.rendered.len() - GENERATION.len();
                if let Some(name) = &turn.call {
                    let assistant = expected.len();
                    let call = assistant + 5;
                    let reasoning = end + GENERATION.len();
                    let call_start = end + ASSISTANT.len();
                    let name_start = call_start + CALL_OPEN.len();
                    let name_end = name_start + name.len();
                    expected.extend([
                        (Kind::MessageFrame, Origin::Substance, None, end..tail),
                        (Kind::Frame, Origin::Frame, Some(assistant), end..reasoning),
                        (
                            Kind::Reasoning,
                            Origin::Frame,
                            Some(assistant),
                            reasoning..reasoning,
                        ),
                        (
                            Kind::Frame,
                            Origin::Frame,
                            Some(assistant),
                            reasoning..call_start,
                        ),
                        (
                            Kind::Message,
                            Origin::Frame,
                            Some(assistant),
                            call_start..call_start,
                        ),
                        (
                            Kind::Call,
                            Origin::Substance,
                            Some(assistant),
                            call_start..tail,
                        ),
                        (
                            Kind::Frame,
                            Origin::Frame,
                            Some(call),
                            call_start..name_start,
                        ),
                        (
                            Kind::CallName,
                            Origin::Substance,
                            Some(call),
                            name_start..name_end,
                        ),
                        (Kind::Frame, Origin::Frame, Some(call), name_end..tail),
                    ]);
                }
                expected.push((Kind::Frame, Origin::Frame, None, tail..turn.rendered.len()));
                let ids = tokenizer.encode(&turn.rendered).unwrap();
                let token_bytes = ids
                    .iter()
                    .scan(0, |at, &id| {
                        let start = *at;
                        *at += tokenizer.decoded_token_len(id).unwrap();
                        Some(start..*at)
                    })
                    .collect::<Vec<_>>();
                for (ordinal, (kind, origin, parent, bytes)) in expected.into_iter().enumerate() {
                    let exact = origin == Origin::Substance;
                    let form = match (exact, kind) {
                        (false, _) => ComparisonForm::ContextOnly,
                        (true, Kind::Call) => ComparisonForm::CallBody,
                        (true, _) => ComparisonForm::Subspan,
                    };
                    let committed = ids
                        .iter()
                        .zip(&token_bytes)
                        .filter(|(_, span)| {
                            !bytes.is_empty() && span.start < bytes.end && bytes.start < span.end
                        })
                        .map(|(&id, _)| id)
                        .collect::<Vec<_>>();
                    let independent = tokenizer.encode(&turn.rendered[bytes.clone()]).unwrap();
                    for (ids, independent) in [(committed, false), (independent, true)] {
                        if independent && !exact {
                            continue;
                        }
                        let entry = actual.next().expect("missing authored extent");
                        let extent = entry.extent.as_ref().unwrap();
                        assert_eq!(
                            (
                                entry.site,
                                entry.kind,
                                entry.origin,
                                extent.ordinal,
                                extent.parent,
                                &extent.bytes,
                                matches!(extent.tokens, ExtentTokens::Independent)
                            ),
                            (*site, kind, origin, ordinal, parent, &bytes, independent)
                        );
                        assert_eq!(entry.rendered, turn.rendered[bytes.clone()]);
                        assert_eq!(entry.rendered_ids, ids);
                        assert_eq!(
                            (entry.checks_exact(), entry.form, entry.ending),
                            (exact, form, None)
                        );
                        let aligned = independent
                            || !token_bytes.iter().any(|token| {
                                (token.start < bytes.start && bytes.start < token.end)
                                    || (token.start < bytes.end && bytes.end < token.end)
                            });
                        assert_eq!(
                            entry.exact_ids(),
                            if exact && aligned {
                                ids.as_slice()
                            } else {
                                &[]
                            }
                        );
                        let shingles = exact
                            && aligned
                            && (matches!(kind, Kind::ContentBlock | Kind::CallName)
                                || (whole_scalar && kind == Kind::Message))
                            && ids.len() >= 13;
                        assert_eq!(entry.shingle_range, shingles.then_some(0..ids.len()));
                    }
                }
            }
            assert!(actual.next().is_none());
        }
        macro_rules! review {
            ($other_splits:expr) => {
                review_catalog(
                    ReviewInput {
                        preimages: &objects,
                        catalog: &rows,
                        other_splits: $other_splits,
                        links: &[],
                        forms: None,
                        suites: &suites,
                    },
                    &tokenizer,
                    budget(FAMILY_LIMITS),
                    &mut scratch_file,
                    &mut scratch.disk(u64::MAX),
                    |_, _, _| Ok(()),
                )
            };
        }
        assert_eq!(
            review!(vec![])
                .unwrap()
                .problems(suites.to_vec(), LIMITS)
                .unwrap()
                .len(),
            2
        );
        let mut copy = |text: &str, ids: &[u32], want| {
            let ids = [ids];
            let by_bytes = training(text.as_bytes());
            let by_ids = FamilyRecord {
                source_tokens: &ids,
                ..training(b"separate archive")
            };
            for other in [by_bytes, by_ids] {
                assert!(
                    matches!(review!(vec![other]), Err(ReviewError::Blocked(block)) if block == want),
                    "trial {trial} {text:?} {want:?}"
                );
            }
        };
        for ((chats, _, _, _), comparisons) in cases.iter().zip(&comparisons) {
            for turn in chats.values() {
                if !whole_scalar {
                    for block in &turn.blocks {
                        copy(
                            block,
                            &tokenizer.encode(block).unwrap(),
                            FamilyBlock::ExactCopyCheck,
                        );
                    }
                }
                let payload = turn.blocks.concat();
                copy(
                    &payload,
                    &tokenizer.encode(&payload).unwrap(),
                    FamilyBlock::ExactCopyCheck,
                );
                if let Some(name) = &turn.call {
                    let body = format!("{CALL_OPEN}{name}{CALL_CLOSE}");
                    copy(
                        &body,
                        &tokenizer.encode(&body).unwrap(),
                        FamilyBlock::ExactCopyCheck,
                    );
                    let quoted = format!("Prior dispatch quoted {body} in the register.");
                    copy(
                        &quoted,
                        &tokenizer.encode(&quoted).unwrap(),
                        FamilyBlock::FamilyOverlap,
                    );
                }
            }
            for child in comparisons
                .iter()
                .filter(|entry| matches!(entry.child, Some(Site::GradedPrefix(..))))
            {
                copy(
                    &child.rendered,
                    &child.rendered_ids,
                    FamilyBlock::ExactCopyCheck,
                );
            }
        }
    }
}
