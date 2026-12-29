#[allow(dead_code, reason = "This target stops at the catalog review boundary")]
#[path = "../src/catalog/build.rs"]
mod build;
#[allow(
    dead_code,
    reason = "Other catalog targets exercise the rest of the importer"
)]
#[path = "../src/catalog.rs"]
mod catalog;
#[path = "../src/catalog/inventory.rs"]
mod inventory;
#[allow(
    dead_code,
    reason = "Suite replay is covered by the catalog build target"
)]
#[path = "../src/catalog/prefixes.rs"]
mod prefixes;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

#[cfg(windows)]
use nacre_host::windows::files::{Directory, Name};
#[cfg(unix)]
use std::{
    fs::DirBuilder,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
};

use build::{
    CatalogLimits, CatalogRecord, FormReviews, FrozenForm, Preimages, ReviewBudget, ReviewError,
    ReviewInput, ScratchDisk, SuiteProblem, review_catalog,
};
use catalog::Importer;
use inventory::{
    Approval, IndependentReview, InventoryBudget, InventoryInput, InventoryLimits, JOIN_BYTES,
    Lineage, Manifest, OriginEvidence, OriginFinding, Predecessor, RetainedSource, ReviewAuthority,
    ReviewRecord, ReviewedInventory, SourceRole, Transcript, contributor_verdict,
    inventory_manifest, prepare_inventory_review, replay_inventory as review_inventory,
    transcript_end,
};
use nacre_codec::{BoundedBytes, BoundedString, Decode, Encode, Hash, List, SortedSet, VarU64};
use nacre_exam::{
    Blob, Body, Check, Document, Error, Guard, ObjectKey, ObjectKind, Problem, Source,
    offline::{
        Family, FamilyBlock, FamilyBudget, FamilyCandidate, FamilyLink, FamilyProvenance,
        FamilyRecord, FamilyRepresentative, FamilyReview, InventoryEntry,
        InventoryRole::{self, Audit, Control, Excluded, Proposed, Retained, Retired, Training},
        Relationship::{self, ConversationTree, RelatedTemplate, Revision, Translation},
        find_shingle_pairs::{self, ShingleBudget, ShingleReason},
        original_blob_id, review_families,
    },
};
use nacre_text::Tokenizer;

const ROLES: [InventoryRole; 7] = [
    Proposed, Retained, Retired, Training, Control, Audit, Excluded,
];
const LIMITS: CatalogLimits = CatalogLimits {
    rows: usize::MAX,
    source_visits: usize::MAX,
    bytes: usize::MAX,
    tokenization_bytes: usize::MAX,
    retained_bytes: usize::MAX,
    output_bytes: usize::MAX,
};
const BUDGET: InventoryBudget = InventoryBudget {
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

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let path =
            std::env::temp_dir().join(format!("nacre-b23a-{:032x}", u128::from_le_bytes(random)));
        #[cfg(unix)]
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        #[cfg(windows)]
        Directory::open(path.parent().unwrap())
            .unwrap()
            .create_private_child(&Name::native(path.file_name().unwrap()).unwrap())
            .unwrap();
        Self(path)
    }

    fn file(&self, name: &str) -> File {
        self.open_file(name, false)
    }

    fn disk(&self, remaining: u64) -> ScratchDisk {
        #[cfg(unix)]
        return ScratchDisk::new(remaining);
        #[cfg(windows)]
        {
            ScratchDisk::in_directory(remaining, &self.0).unwrap()
        }
    }

    fn open_file(&self, name: &str, append: bool) -> File {
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        options
            .write(true)
            .append(append)
            .create_new(true)
            .mode(0o600);
        #[cfg(windows)]
        {
            Directory::open_private(&self.0)
                .unwrap()
                .create_file(&Name::text(name).unwrap())
                .unwrap();
            options.write(!append).append(append);
        }
        options.open(self.0.join(name)).unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

struct Rehearsal<'a> {
    review: IndependentReview<'a>,
    authority: ReviewAuthority<'a>,
}

impl Rehearsal<'_> {
    fn approve(frozen: &Manifest) -> Self {
        let revision = frozen.revision().unwrap();
        let exclusions = frozen.roles[6].unwrap();
        let review = IndependentReview {
            operator: ReviewRecord {
                principal: [240; 32],
                revision,
                record: b"Inert operator review record.",
            },
            custodian: ReviewRecord {
                principal: [241; 32],
                revision,
                record: b"Inert custodian review record.",
            },
            exclusions,
            residual_relatedness: b"Toy project grouping and unknown upstream exposure.",
        };
        let (operator_reference, custodian_reference) =
            review.references(&mut { BUDGET.reconciliation }).unwrap();
        let authority = ReviewAuthority {
            operator: review.operator.principal,
            custodian: review.custodian.principal,
            operator_reference,
            custodian_reference,
            excluded_roster: exclusions,
            contributors: &[[242; 32]],
            predecessor: None,
        };
        Self { review, authority }
    }

    fn approval<'a>(&'a self, frozen: &'a Manifest) -> Approval<'a> {
        Approval {
            frozen,
            evidence: &self.review,
            authority: &self.authority,
        }
    }
}

struct Tools {
    tokenizer: Tokenizer,
    importer: Importer,
    scratch: Scratch,
}

impl Tools {
    fn run<'a>(
        &'a self,
        input: InventoryInput<'a>,
        budget: InventoryBudget,
    ) -> Result<ReviewedInventory<'a>, ReviewError> {
        let frozen = inventory_manifest(&input, &mut { BUDGET.reconciliation })?;
        let review = Rehearsal::approve(&frozen);
        review_inventory(
            input,
            review.approval(&frozen),
            &self.tokenizer,
            budget,
            &self.scratch.0,
        )
    }

    fn run_lineage<'a>(
        &'a self,
        input: InventoryInput<'a>,
        lineage: &Lineage<'a, '_>,
        predecessor: Option<Hash>,
        budget: InventoryBudget,
    ) -> Result<ReviewedInventory<'a>, ReviewError> {
        let prepared = prepare_inventory_review(
            &input,
            lineage,
            &self.tokenizer,
            &mut { BUDGET.reconciliation },
            &mut { BUDGET.catalog.preparation },
        )?;
        let frozen = *prepared.manifest();
        let mut review = Rehearsal::approve(&frozen);
        review.authority.predecessor = predecessor;
        inventory::review_inventory(
            input,
            lineage,
            review.approval(&frozen),
            &self.tokenizer,
            budget,
            &self.scratch.0,
        )
    }
}

fn input<'a>(
    preimages: &'a Preimages,
    catalog: &'a [CatalogRecord<'a>],
    outside: Vec<FamilyRecord<'a, Hash>>,
    links: &'a [FamilyLink<Hash>],
    origins: &'a [OriginEvidence<'a>],
) -> InventoryInput<'a> {
    InventoryInput {
        catalog: ReviewInput {
            preimages,
            catalog,
            other_splits: outside,
            links,
            suites: &[],
            forms: None,
        },
        origins,
    }
}

fn id(n: u32) -> Hash {
    let mut value = [0; 32];
    value[..4].copy_from_slice(&n.to_be_bytes());
    value
}

fn evidence<'a>(role: InventoryRole, member: Hash) -> OriginEvidence<'a> {
    OriginEvidence {
        role,
        member,
        finding: if role == Excluded {
            OriginFinding::Fixture
        } else {
            OriginFinding::Human
        },
        record: b"Inert origin evidence.",
    }
}

fn external<'a>(role: InventoryRole, member: Hash, original: &'a [u8]) -> FamilyRecord<'a, Hash> {
    FamilyRecord {
        entry: InventoryEntry {
            id: member,
            role,
            original: Some(original),
            rendering: None,
            tokens: None,
        },
        additional_originals: &[],
        source_tokens: &[],
        provenance: if role == Excluded {
            FamilyProvenance::ExcludedFixture
        } else {
            FamilyProvenance::Cleared
        },
        project: None,
        candidate: None,
    }
}

fn link(first: u32, second: u32, relationship: Relationship) -> FamilyLink<Hash> {
    FamilyLink {
        first: id(first),
        second: id(second),
        relationship,
    }
}

fn invalid<T>(result: Result<T, ReviewError>, want: &'static str) {
    match result {
        Err(ReviewError::InvalidRecord(Error::Invalid(message))) => assert_eq!(message, want),
        Err(error) => panic!("expected invalid {want:?}, got {error:?}"),
        Ok(_) => panic!("expected invalid {want:?}, got success"),
    }
}

fn blocked<T>(result: Result<T, ReviewError>, want: FamilyBlock) {
    match result {
        Err(ReviewError::Blocked(block)) => assert_eq!(block, want),
        Err(error) => panic!("expected block {want:?}, got {error:?}"),
        Ok(_) => panic!("expected block {want:?}, got success"),
    }
}

fn incomplete<T>(result: Result<T, ReviewError>, want: &str) {
    match result {
        Err(ReviewError::Incomplete(error)) => assert!(error.to_string().contains(want), "{error}"),
        Err(error) => panic!("expected incomplete {want:?}, got {error:?}"),
        Ok(_) => panic!("expected incomplete {want:?}, got success"),
    }
}

type Join = (Hash, Hash, u8, u8);

fn transcript(reviewed: &mut ReviewedInventory<'_>) -> Vec<Join> {
    let mut bytes = Vec::new();
    reviewed
        .transcript()
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    let (joins, remainder) = bytes.as_chunks::<JOIN_BYTES>();
    assert!(remainder.is_empty());
    joins
        .iter()
        .map(|join| {
            (
                join[..32].try_into().unwrap(),
                join[32..64].try_into().unwrap(),
                join[64],
                join[65],
            )
        })
        .collect()
}

fn put(objects: &mut Preimages, kind: ObjectKind, record: &impl Encode) -> Hash {
    let wire = record.encode_to_vec();
    let key = ObjectKey::from_wire(kind, &wire);
    objects.insert(key, wire);
    key.id
}

fn blob(objects: &mut Preimages, data: &[u8]) -> Hash {
    put(
        objects,
        ObjectKind::Blob,
        &Blob {
            data: BoundedBytes::new(data.to_vec()).unwrap(),
        },
    )
}

fn field(bytes: &[u8], out: &mut Vec<u8>) {
    VarU64(bytes.len() as u64).encode(out);
    out.extend_from_slice(bytes);
}

fn source(
    objects: &mut Preimages,
    original: &[u8],
    revision: &str,
    transformation: &str,
    evidence: &[u8],
) -> Hash {
    let original = blob(objects, original);
    let provenance = blob(objects, evidence);
    let notices = blob(objects, b"Inert specimen notice.");
    put(
        objects,
        ObjectKind::Source,
        &Source {
            corpus: BoundedString::new("Inert specimens".into()).unwrap(),
            uri: BoundedString::new("urn:fixture:b23a".into()).unwrap(),
            revision: BoundedString::new(revision.into()).unwrap(),
            license: BoundedString::new("CC0-1.0".into()).unwrap(),
            license_uri: BoundedString::new("urn:fixture:cc0".into()).unwrap(),
            notices,
            provenance,
            original,
            transform: BoundedString::new(transformation.into()).unwrap(),
        },
    )
}

fn verbatim(objects: &mut Preimages, text: &[u8]) -> Hash {
    let mut provenance = vec![1, 0, 0];
    field(b"Inert source provenance.", &mut provenance);
    field(b"Inert source clearance.", &mut provenance);
    source(objects, text, "1", "verbatim-v1", &provenance)
}

fn document(
    objects: &mut Preimages,
    tokenizer: &Tokenizer,
    sources: &[Hash],
    rendering: &[u8],
) -> Hash {
    let rendered = blob(objects, rendering);
    put(
        objects,
        ObjectKind::Document,
        &Document {
            sources: SortedSet::new(sources.to_vec()).unwrap(),
            rendered,
            tokens: List::new(tokenizer.encode_bytes(rendering).unwrap()).unwrap(),
        },
    )
}

fn typed<'a>(role: InventoryRole, member: u32, sources: &'a [Hash]) -> CatalogRecord<'a> {
    CatalogRecord {
        id: id(member),
        role,
        provenance: FamilyProvenance::Cleared,
        project: None,
        sources,
        document: None,
        candidate: None,
    }
}

fn reconciliation_input<'a>(
    objects: &'a Preimages,
    origins: &'a [OriginEvidence<'a>],
    recorded: bool,
) -> InventoryInput<'a> {
    let mut rows = vec![
        external(Training, id(1), b"umber key"),
        external(Control, id(2), b"steel gate"),
        external(Audit, id(3), b"alder plank"),
        external(Excluded, id(4), b"knotted rope"),
    ];
    rows[0].source_tokens = if recorded { &[&[71, 72]] } else { &[] };
    input(objects, &[], rows, &[], origins)
}

fn check_reconciliation(tools: &Tools) {
    let objects = Preimages::new();
    let origins = [
        evidence(Training, id(1)),
        evidence(Control, id(2)),
        evidence(Audit, id(3)),
        evidence(Excluded, id(4)),
    ];
    let frozen = inventory_manifest(&reconciliation_input(&objects, &origins, true), &mut {
        BUDGET.reconciliation
    })
    .unwrap();
    assert_eq!(
        frozen.roles.map(|r| r.unwrap().count),
        [0, 0, 0, 1, 1, 1, 1]
    );
    let clean = Rehearsal::approve(&frozen);
    let check = |data: InventoryInput<'_>, approved: Approval<'_>| {
        review_inventory(data, approved, &tools.tokenizer, BUDGET, &tools.scratch.0).map(
            |mut reviewed| {
                assert!(transcript(&mut reviewed).is_empty());
            },
        )
    };
    let original = review_inventory(
        reconciliation_input(&objects, &origins, true),
        clean.approval(&frozen),
        &tools.tokenizer,
        BUDGET,
        &tools.scratch.0,
    );
    assert!(contributor_verdict(&original));
    assert_eq!(original.unwrap().catalog().families().len(), 3);
    let changed = review_inventory(
        reconciliation_input(&objects, &origins, false),
        clean.approval(&frozen),
        &tools.tokenizer,
        BUDGET,
        &tools.scratch.0,
    );
    assert!(!contributor_verdict(&changed));
    invalid(changed, "inventory role contents differ");

    for role in 0..ROLES.len() {
        let mut omitted = frozen;
        omitted.roles[role] = None;
        invalid(
            check(
                reconciliation_input(&objects, &origins, true),
                clean.approval(&omitted),
            ),
            "missing inventory role roster",
        );
    }
    for count in [0, 1, 2] {
        let mut counted = frozen;
        counted.roles[3].as_mut().unwrap().count = count;
        let rehearsal = Rehearsal::approve(&counted);
        let result = check(
            reconciliation_input(&objects, &origins, true),
            rehearsal.approval(&counted),
        );
        if count == 1 {
            result.unwrap()
        } else {
            invalid(result, "inventory role count differs")
        }
    }

    let mut missing = reconciliation_input(&objects, &origins[..3], true);
    missing.catalog.other_splits.pop();
    invalid(
        check(missing, clean.approval(&frozen)),
        "inventory role count differs",
    );
    let mut more = origins.to_vec();
    more.push(evidence(Control, id(5)));
    let mut extra = reconciliation_input(&objects, &more, true);
    extra
        .catalog
        .other_splits
        .push(external(Control, id(5), b"agate rod"));
    invalid(
        check(extra, clean.approval(&frozen)),
        "inventory role count differs",
    );
    invalid(
        check(
            reconciliation_input(&objects, &origins[..3], true),
            clean.approval(&frozen),
        ),
        "missing inventory origin evidence",
    );
    invalid(
        check(
            reconciliation_input(&objects, &more, true),
            clean.approval(&frozen),
        ),
        "extra inventory origin evidence",
    );
    let mut repeat = origins.to_vec();
    repeat.push(evidence(Control, id(2)));
    invalid(
        check(
            reconciliation_input(&objects, &repeat, true),
            clean.approval(&frozen),
        ),
        "repeated inventory origin evidence",
    );
    let mut repeated_row = reconciliation_input(&objects, &origins, true);
    repeated_row
        .catalog
        .other_splits
        .push(external(Control, id(2), b"paper cylinder"));
    invalid(
        check(repeated_row, clean.approval(&frozen)),
        "repeated conflicting inventory member",
    );

    let added_link = [link(1, 2, Translation)];
    let mut changed = reconciliation_input(&objects, &origins, true);
    changed.catalog.links = &added_link;
    invalid(
        check(changed, clean.approval(&frozen)),
        "inventory links differ",
    );
    let mut extra_objects = Preimages::new();
    blob(&mut extra_objects, b"extra unreviewed wire");
    let mut changed = reconciliation_input(&objects, &origins, true);
    changed.catalog.preimages = &extra_objects;
    invalid(
        check(changed, clean.approval(&frozen)),
        "inventory typed preimages differ",
    );

    let mut shuffled = reconciliation_input(&objects, &origins, true);
    shuffled.catalog.other_splits.reverse();
    assert_eq!(
        inventory_manifest(&shuffled, &mut { BUDGET.reconciliation }).unwrap(),
        frozen
    );
    for changed in [b"".as_slice(), b"Inert rewritten origin.", b" \t\r"] {
        let mut origins = origins;
        origins[0].record = changed;
        invalid(
            check(
                reconciliation_input(&objects, &origins, true),
                clean.approval(&frozen),
            ),
            if changed.iter().all(u8::is_ascii_whitespace) {
                "missing inventory evidence"
            } else {
                "inventory role contents differ"
            },
        );
    }
    for finding in [
        OriginFinding::DeveloperOutput,
        OriginFinding::Fixture,
        OriginFinding::Inseparable,
        OriginFinding::Unknown,
    ] {
        for row in 0..origins.len() - 1 {
            let mut origins = origins;
            origins[row].finding = finding;
            invalid(
                check(
                    reconciliation_input(&objects, &origins, true),
                    clean.approval(&frozen),
                ),
                "ineligible inventory origin",
            );
        }
    }
    let mut allowed = origins;
    allowed[0].finding = OriginFinding::EligibleOpen;
    assert!(
        tools
            .run(reconciliation_input(&objects, &allowed, true), BUDGET)
            .is_ok()
    );

    let mut changed = reconciliation_input(&objects, &origins, true);
    changed.catalog.other_splits[0].project = Some(id(301));
    invalid(
        check(changed, clean.approval(&frozen)),
        "inventory role contents differ",
    );

    let mut foreign = Rehearsal::approve(&frozen);
    foreign.review.custodian.revision = id(2000);
    invalid(
        check(
            reconciliation_input(&objects, &origins, true),
            foreign.approval(&frozen),
        ),
        "inventory review revision differs",
    );
    foreign.review.custodian.revision = frozen.revision().unwrap();
    foreign.review.custodian.record = b"Changed custodian review";
    invalid(
        check(
            reconciliation_input(&objects, &origins, true),
            foreign.approval(&frozen),
        ),
        "inventory review references differ",
    );
    let operator_record = clean.review.operator.record;
    for len in [
        operator_record.len() - 1,
        operator_record.len(),
        operator_record.len() + 1,
    ] {
        let mut bytes = operator_record.to_vec();
        bytes.resize(len, b'x');
        let mut review = Rehearsal::approve(&frozen);
        review.review.operator.record = &bytes;
        let result = check(
            reconciliation_input(&objects, &origins, true),
            review.approval(&frozen),
        );
        if len == operator_record.len() {
            result.unwrap();
        } else {
            invalid(result, "inventory review references differ");
        }
    }
    foreign = Rehearsal::approve(&frozen);
    foreign.review.operator.record = b"Changed operator record";
    invalid(
        check(
            reconciliation_input(&objects, &origins, true),
            foreign.approval(&frozen),
        ),
        "inventory review references differ",
    );
    foreign = Rehearsal::approve(&frozen);
    foreign.review.residual_relatedness = b"";
    invalid(
        check(
            reconciliation_input(&objects, &origins, true),
            foreign.approval(&frozen),
        ),
        "missing inventory evidence",
    );
    foreign.review.residual_relatedness = b"Changed residual relatedness";
    invalid(
        check(
            reconciliation_input(&objects, &origins, true),
            foreign.approval(&frozen),
        ),
        "inventory review references differ",
    );
    foreign = Rehearsal::approve(&frozen);
    foreign.authority.excluded_roster.count -= 1;
    invalid(
        check(
            reconciliation_input(&objects, &origins, true),
            foreign.approval(&frozen),
        ),
        "inventory exclusion coverage differs",
    );
    foreign = Rehearsal::approve(&frozen);
    foreign.review.exclusions.digest[0] ^= 1;
    invalid(
        check(
            reconciliation_input(&objects, &origins, true),
            foreign.approval(&frozen),
        ),
        "inventory exclusion coverage differs",
    );
    foreign = Rehearsal::approve(&frozen);
    foreign.review.custodian.principal = foreign.review.operator.principal;
    foreign.authority.custodian = foreign.authority.operator;
    invalid(
        check(
            reconciliation_input(&objects, &origins, true),
            foreign.approval(&frozen),
        ),
        "inventory reviewers are not independent",
    );
    for principal in [[240; 32], [241; 32]] {
        let mut foreign = Rehearsal::approve(&frozen);
        let contributors = [principal];
        foreign.authority.contributors = &contributors;
        invalid(
            check(
                reconciliation_input(&objects, &origins, true),
                foreign.approval(&frozen),
            ),
            "inventory reviewers are not independent",
        );
    }

    let empty = tools
        .run(input(&objects, &[], vec![], &[], &[]), BUDGET)
        .unwrap();
    assert!(empty.catalog().families().is_empty());
    // The returned review owns the delete-on-close transcript.
    drop(empty);
    assert_eq!(fs::read_dir(&tools.scratch.0).unwrap().count(), 0);
}

#[test]
fn unicode_whitespace_is_blank_inventory_evidence() {
    let path = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tools = Tools {
        tokenizer: Tokenizer::load(&path).unwrap(),
        importer: Importer::load(&path).unwrap(),
        scratch: Scratch::new(),
    };
    let objects = Preimages::new();
    for b in [
        "",
        " ",
        "\u{b}",
        "\u{85}",
        "\u{a0}",
        "\u{2003}",
        "\u{2028}",
        "\u{2029}",
        " \u{2003}x",
    ] {
        let mut results = vec![];
        for slot in 0..4 {
            let mut origins = [evidence(Training, id(1))];
            if slot == 0 {
                origins[0].record = b.as_bytes()
            }
            let data = input(
                &objects,
                &[],
                vec![external(Training, id(1), b"umber key")],
                &[],
                &origins,
            );
            let Ok(frozen) = inventory_manifest(&data, &mut { BUDGET.reconciliation }) else {
                results.push(false);
                continue;
            };
            let mut a = Rehearsal::approve(&frozen);
            match slot {
                1 => a.review.operator.record = b.as_bytes(),
                2 => a.review.custodian.record = b.as_bytes(),
                3 => a.review.residual_relatedness = b.as_bytes(),
                _ => {}
            }
            let Ok((op, cu)) = a.review.references(&mut { BUDGET.reconciliation }) else {
                results.push(false);
                continue;
            };
            a.authority.operator_reference = op;
            a.authority.custodian_reference = cu;
            results.push(contributor_verdict(&review_inventory(
                data,
                a.approval(&frozen),
                &tools.tokenizer,
                BUDGET,
                &tools.scratch.0,
            )));
        }
        assert_eq!(results, [!b.trim().is_empty(); 4], "{b:?}");
    }
}

fn behavior_suite(
    family: Hash,
    focal: Hash,
    prompt_ids: Vec<u32>,
    prompt: std::ops::Range<usize>,
    answer: std::ops::Range<usize>,
    variants: &[prefixes::Variant<'_>],
) -> (Problem, Vec<u8>) {
    behavior_suite_with_role(
        family,
        focal,
        prompt_ids,
        prompt,
        answer,
        variants,
        prefixes::Render::Extract,
    )
}

fn behavior_suite_with_role(
    family: Hash,
    focal: Hash,
    prompt_ids: Vec<u32>,
    prompt: std::ops::Range<usize>,
    answer: std::ops::Range<usize>,
    variants: &[prefixes::Variant<'_>],
    role: prefixes::Render<'_>,
) -> (Problem, Vec<u8>) {
    let mut roster: Vec<_> = variants
        .iter()
        .flat_map(|row| row.sources.iter().copied())
        .collect();
    roster.sort_unstable();
    roster.dedup();
    let problem = Problem {
        family,
        sources: SortedSet::new(roster).unwrap(),
        kind: 17,
        body: Body::Guard(Guard {
            prompt: List::new(prompt_ids).unwrap(),
            minimum: 1,
            check: Check::Exact(SortedSet::new(vec![List::new(vec![34]).unwrap()]).unwrap()),
        }),
    };
    let recipe = guard_recipe_with_role(
        &problem,
        variants,
        &[prefixes::Span {
            source: focal,
            range: prompt,
            join: "",
        }],
        prefixes::Render::Extract,
        &[prefixes::Span {
            source: focal,
            range: answer,
            join: "",
        }],
        role,
    );
    (problem, recipe)
}

fn guard_recipe(
    problem: &Problem,
    variants: &[prefixes::Variant<'_>],
    prompt: &[prefixes::Span<'_>],
    render: prefixes::Render,
    answer: &[prefixes::Span<'_>],
) -> Vec<u8> {
    guard_recipe_with_role(
        problem,
        variants,
        prompt,
        render,
        answer,
        prefixes::Render::Extract,
    )
}

fn guard_recipe_with_role(
    problem: &Problem,
    variants: &[prefixes::Variant<'_>],
    prompt: &[prefixes::Span<'_>],
    render: prefixes::Render<'_>,
    answer: &[prefixes::Span<'_>],
    answer_render: prefixes::Render<'_>,
) -> Vec<u8> {
    let key = ObjectKey::from_wire(ObjectKind::Problem, &problem.encode_to_vec());
    let mut recipe = Vec::new();
    prefixes::RECIPE_VERSION.encode(&mut recipe);
    key.id.encode(&mut recipe);
    VarU64(variants.len() as u64).encode(&mut recipe);
    for variant in variants {
        variant.encode(&mut recipe);
    }
    prefixes::Row {
        site: prefixes::Site::GuardPrompt(0),
        exact_stop: None,
        render,
        parts: prompt,
    }
    .encode(&mut recipe);
    prefixes::Row {
        site: prefixes::Site::Exact(0),
        exact_stop: Some(nacre_text::END_OF_TEXT),
        render: answer_render,
        parts: answer,
    }
    .encode(&mut recipe);
    recipe
}

fn supplied_suite<'a>(
    problem: &Problem,
    variants: &'a [prefixes::Variant<'a>],
    recipes: &'a [u8],
) -> SuiteProblem<'a> {
    let wire = problem.encode_to_vec();
    SuiteProblem {
        review: prefixes::Review {
            problem: ObjectKey::from_wire(ObjectKind::Problem, &wire),
            variants,
            recipes,
        },
        wire,
    }
}

fn check_components(tools: &Tools) {
    let mut objects = Preimages::new();
    let texts = [
        b"copper pencil".as_slice(),
        b"stone jacket",
        b"dawn saffron",
        b"ink shed",
        b"tangerine chalk",
        b"blue axle",
    ];
    let sources = texts.map(|text| [verbatim(&mut objects, text)]);
    let prompt = tools.tokenizer.decode(&nacre_text::GUARD_SUFFIX).unwrap();
    let answer = tools
        .tokenizer
        .decode(&[34, nacre_text::END_OF_TEXT])
        .unwrap();
    let guard = format!("{prompt}{answer}");
    let focal = verbatim(&mut objects, guard.as_bytes());
    let mut first_variant_sources = [sources[4][0], focal];
    first_variant_sources.sort_unstable();
    let documents = std::array::from_fn::<_, 4, _>(|i| {
        document(&mut objects, &tools.tokenizer, &sources[i], texts[i])
    });
    let rows = || {
        [
            CatalogRecord {
                document: Some(documents[0]),
                candidate: Some(FamilyCandidate::Loss {
                    kind: 0,
                    document: documents[0],
                }),
                ..typed(Proposed, 1, &sources[0])
            },
            CatalogRecord {
                document: Some(documents[1]),
                candidate: Some(FamilyCandidate::Loss {
                    kind: 0,
                    document: documents[1],
                }),
                ..typed(Proposed, 2, &sources[1])
            },
            CatalogRecord {
                document: Some(documents[2]),
                ..typed(Retained, 3, &sources[2])
            },
            CatalogRecord {
                document: Some(documents[2]),
                ..typed(Retired, 3, &sources[2])
            },
            CatalogRecord {
                document: Some(documents[2]),
                ..typed(Retired, 3, &sources[2])
            },
            CatalogRecord {
                document: Some(documents[3]),
                ..typed(Retired, 4, &sources[3])
            },
            CatalogRecord {
                candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
                ..typed(Proposed, 5, &first_variant_sources)
            },
            CatalogRecord {
                candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
                ..typed(Proposed, 6, &sources[5])
            },
        ]
    };
    let origins = [
        evidence(Proposed, id(1)),
        evidence(Proposed, id(2)),
        evidence(Retained, id(3)),
        evidence(Retired, id(3)),
        evidence(Retired, id(4)),
        evidence(Proposed, id(5)),
        evidence(Proposed, id(6)),
        evidence(Training, id(7)),
        evidence(Control, id(8)),
        evidence(Audit, id(9)),
        evidence(Excluded, id(10)),
    ];
    let outside = || {
        vec![
            external(Training, id(7), b"quiet mound"),
            external(Control, id(8), b"crimson ladder"),
            external(Audit, id(9), b"gray cotton"),
            external(Excluded, id(10), b"pearl and tin"),
        ]
    };
    let links = [
        link(6, 5, RelatedTemplate),
        link(4, 3, ConversationTree),
        link(2, 1, Translation),
        link(3, 2, Revision),
        link(4, 1, Revision),
    ];
    let expected = vec![
        (id(1), id(2), 0, 2),
        (id(1), id(4), 0, 1),
        (id(2), id(3), 0, 1),
        (id(3), id(4), 0, 5),
        (id(5), id(6), 0, 3),
    ];
    let family_label = texts[..4]
        .iter()
        .map(|text| original_blob_id(text))
        .min()
        .unwrap();
    let chosen = usize::from(documents[1] < documents[0]);
    let catalog = rows();
    let behavior_label = [texts[4], texts[5], guard.as_bytes()]
        .map(original_blob_id)
        .into_iter()
        .min()
        .unwrap();
    let variants = [6, 7].map(|i| prefixes::Variant {
        id: catalog[i].id,
        sources: catalog[i].sources,
    });
    let (problem, recipe) = behavior_suite(
        behavior_label,
        focal,
        nacre_text::GUARD_SUFFIX.to_vec(),
        0..prompt.len(),
        prompt.len()..guard.len(),
        &variants,
    );
    let suites = [supplied_suite(&problem, &variants, &recipe)];
    let mut data = input(&objects, &catalog, outside(), &links, &origins);
    data.catalog.suites = &suites;
    let freeze = inventory_manifest(&data, &mut { BUDGET.reconciliation }).unwrap();
    assert_eq!(
        freeze.roles.map(|r| r.unwrap().count),
        [4, 1, 3, 1, 1, 1, 1]
    );
    let mut reviewed = tools.run(data, BUDGET).unwrap();
    assert_eq!(transcript(&mut reviewed), expected);
    let families = reviewed.catalog().families();
    assert_eq!(families.len(), 5);
    assert!(families.contains(&Family {
        label: family_label,
        members: [1, 2, 3, 4].map(id).to_vec(),
        representative: Some(FamilyRepresentative::Loss {
            kind: 0,
            member: id(chosen as u32 + 1),
            document: documents[chosen],
        }),
        fresh: false,
    }));
    assert!(families.contains(&Family {
        label: behavior_label,
        members: vec![id(5), id(6)],
        representative: Some(FamilyRepresentative::Behavior {
            kind: 17,
            variants: vec![id(5), id(6)]
        }),
        fresh: true,
    }));
    let problems = reviewed
        .catalog()
        .problems(suites.to_vec(), LIMITS)
        .unwrap();
    assert_eq!(problems.len(), 2);
    assert_eq!(problems.iter().find(|row| row.kind == 17), Some(&problem));
    invalid(
        reviewed.catalog().problems(
            vec![supplied_suite(&problem, &variants[..1], &recipe)],
            LIMITS,
        ),
        "catalog suite variants or kind",
    );
    for member in [7, 8, 9] {
        assert!(
            families
                .iter()
                .any(|family| family.members == [id(member)] && !family.fresh)
        );
    }

    let mut shuffled = rows();
    shuffled.reverse();
    let mut shuffled_links = std::array::from_fn::<_, 5, _>(|i| FamilyLink {
        first: links[i].first,
        second: links[i].second,
        relationship: links[i].relationship,
    });
    shuffled_links.rotate_right(2);
    for edge in &mut shuffled_links {
        std::mem::swap(&mut edge.first, &mut edge.second);
    }
    let mut shuffled_external = outside();
    shuffled_external.reverse();
    let mut shuffled_origins = origins;
    shuffled_origins.reverse();
    let approval = Rehearsal::approve(&freeze);
    let mut shuffled_data = input(
        &objects,
        &shuffled,
        shuffled_external,
        &shuffled_links,
        &shuffled_origins,
    );
    shuffled_data.catalog.suites = &suites;
    let mut again = review_inventory(
        shuffled_data,
        approval.approval(&freeze),
        &tools.tokenizer,
        BUDGET,
        &tools.scratch.0,
    )
    .unwrap();
    assert_eq!(transcript(&mut again), expected);
    assert_eq!(again.catalog().families(), families);

    let mut changed = rows();
    changed[1].candidate = Some(FamilyCandidate::Loss {
        kind: 1,
        document: documents[1],
    });
    blocked(
        tools.run(
            input(&objects, &changed, outside(), &links, &origins),
            BUDGET,
        ),
        FamilyBlock::CrossKind(family_label),
    );

    for role in [Training, Control, Audit, Excluded] {
        let project = id(1234);
        let mut changed = rows();
        changed[0].project = Some(project);
        let mut external = outside();
        external
            .iter_mut()
            .find(|row| row.entry.role == role)
            .unwrap()
            .project = Some(project);
        blocked(
            tools.run(
                input(&objects, &changed, external, &links, &origins),
                BUDGET,
            ),
            FamilyBlock::ProjectOverlap(project),
        );
    }

    let bridge = [link(1, 10, Translation), link(10, 5, Revision)];
    blocked(
        tools.run(
            input(&objects, &catalog, outside(), &bridge, &origins),
            BUDGET,
        ),
        FamilyBlock::ExcludedFixture,
    );
    let unknown = [link(1, 100, Translation)];
    blocked(
        tools.run(
            input(&objects, &catalog, outside(), &unknown, &origins),
            BUDGET,
        ),
        FamilyBlock::UnknownLink,
    );

    for role in [Retained, Retired] {
        let history = if role == Retained {
            &catalog[2..3]
        } else {
            &catalog[3..5]
        };
        let evidence = [evidence(role, id(3))];
        let reviewed = tools
            .run(input(&objects, history, vec![], &[], &evidence), BUDGET)
            .unwrap();
        let [family] = reviewed.catalog().families() else {
            panic!("expected one historical family")
        };
        assert_eq!(family.members, [id(3)]);
        assert!(!family.fresh);
    }
    let conflicting_history = [
        typed(Retained, 3, &sources[2]),
        typed(Retired, 3, &sources[3]),
    ];
    invalid(
        tools.run(
            input(&objects, &conflicting_history, vec![], &[], &origins[2..4]),
            BUDGET,
        ),
        "catalog member history links",
    );
    let proposed = [
        CatalogRecord {
            document: Some(documents[2]),
            ..typed(Proposed, 3, &sources[2])
        },
        CatalogRecord {
            document: Some(documents[2]),
            ..typed(Retired, 3, &sources[2])
        },
    ];
    let evidence = [evidence(Proposed, id(3)), evidence(Retired, id(3))];
    blocked(
        tools.run(input(&objects, &proposed, vec![], &[], &evidence), BUDGET),
        FamilyBlock::ExactCopyCheck,
    );

    let loss_only = &catalog[..6];
    let reviewed = tools
        .run(
            input(&objects, loss_only, vec![], &links[1..4], &origins[..5]),
            BUDGET,
        )
        .unwrap();
    let problems = reviewed.catalog().problems(vec![], LIMITS).unwrap();
    assert_eq!(problems.len(), 1);
    assert_eq!(problems[0].family, family_label);
    assert_eq!(problems[0].body, Body::Loss(documents[chosen]));
    invalid(
        reviewed.catalog().build(vec![], &mut { LIMITS }),
        "catalog bucket quota",
    );
}

fn bind_form<'a>(
    mut input: InventoryInput<'a>,
    tools: &'a Tools,
    forms: &'a BTreeMap<Hash, FrozenForm>,
) -> InventoryInput<'a> {
    input.catalog.forms = Some(FormReviews {
        importer: &tools.importer,
        documents: forms,
        approved_generators: &[],
    });
    input
}

fn check_transformed_and_normalized(tools: &Tools) {
    let mut objects = Preimages::new();
    // Two reviewed extraction originals. The chosen spans leave the CRLF
    // and trailing bytes in the archived data, outside the rendered document.
    let marker = "[gMASK]".repeat(160);
    let secondary = b"silver jaw\r\n";
    let primary = (0..100)
        .map(|i| format!("{marker} inert tail {i}"))
        .find(|text| original_blob_id(text.as_bytes()) < original_blob_id(secondary))
        .unwrap();
    let originals = [primary.as_bytes(), secondary];
    let mut sources = Vec::new();
    for (ordinal, original) in originals.iter().enumerate() {
        let mut provenance = vec![2, 0, 0];
        VarU64(ordinal as u64).encode(&mut provenance);
        provenance.push(0);
        for bytes in [
            b"1.0".as_slice(),
            b"Inert attribution",
            b"Select a span",
            b"Inert lineage",
            b"Inert clearance",
            b"Inert grant",
        ] {
            field(bytes, &mut provenance);
        }
        provenance.push(0);
        let end = if ordinal == 0 { marker.len() } else { 5 };
        for count in [1, ordinal, 0, end] {
            VarU64(count as u64).encode(&mut provenance);
        }
        field(if ordinal == 0 { b"" } else { b" " }, &mut provenance);
        sources.push(source(
            &mut objects,
            original,
            &ordinal.to_string(),
            catalog::forms::EXTRACT,
            &provenance,
        ));
    }
    sources.sort_unstable();
    let loss = document(
        &mut objects,
        &tools.tokenizer,
        &sources,
        format!("{marker} silve").as_bytes(),
    );
    let rows = [CatalogRecord {
        document: Some(loss),
        candidate: Some(FamilyCandidate::Loss {
            kind: 0,
            document: loss,
        }),
        ..typed(Proposed, 1, &sources)
    }];
    let forms = BTreeMap::from([(
        id(1),
        FrozenForm {
            document: ObjectKey::new(ObjectKind::Document, loss),
            kind: 0,
        },
    )]);
    let origins = [evidence(Proposed, id(1)), evidence(Training, id(2))];
    let single = || input(&objects, &rows, vec![], &[], &origins[..1]);
    let good = tools
        .run(bind_form(single(), tools, &forms), BUDGET)
        .unwrap();
    assert_eq!(
        good.catalog().problems(vec![], LIMITS).unwrap()[0].body,
        Body::Loss(loss)
    );

    let staged = inventory_manifest(&bind_form(single(), tools, &forms), &mut {
        BUDGET.reconciliation
    })
    .unwrap();
    let review = Rehearsal::approve(&staged);
    invalid(
        review_inventory(
            single(),
            review.approval(&staged),
            &tools.tokenizer,
            BUDGET,
            &tools.scratch.0,
        ),
        "inventory form review differs",
    );
    let mut changed = objects.clone();
    changed
        .get_mut(&ObjectKey::new(ObjectKind::Document, loss))
        .unwrap()
        .push(0);
    let data = bind_form(
        input(&changed, &rows, vec![], &[], &origins[..1]),
        tools,
        &forms,
    );
    invalid(
        review_inventory(
            data,
            review.approval(&staged),
            &tools.tokenizer,
            BUDGET,
            &tools.scratch.0,
        ),
        "inventory typed preimages differ",
    );

    // Neither comparison relies on the selected rendering or the first source.
    let mut spill = BUDGET;
    spill.catalog.family.index_bytes = 0;
    for rendering in [false, true] {
        let mut training = external(Training, id(2), b"\t silver\rjaw \t");
        if rendering {
            training.entry.original = Some(b"an unrelated training original");
            training.entry.rendering = Some(b"silver jaw\n");
        }
        blocked(
            tools.run(
                bind_form(
                    input(&objects, &rows, vec![training], &[], &origins),
                    tools,
                    &forms,
                ),
                spill,
            ),
            FamilyBlock::ExactCopyCheck,
        );
    }
    for raw in originals {
        let key = ObjectKey::new(ObjectKind::Blob, original_blob_id(raw));
        assert_eq!(
            Blob::decode_exact(&objects[&key]).unwrap().data.as_slice(),
            raw
        );
    }

    let mut objects = Preimages::new();
    let marker = "[gMASK]".repeat(32);
    let longer = format!("{marker} end");
    let src = [verbatim(&mut objects, marker.as_bytes())];
    let rows = [typed(Proposed, 1, &src)];
    let known = tools.tokenizer.encode_bytes(longer.as_bytes()).unwrap();
    let streams = [known.as_slice()];
    for streams in [&[][..], &streams[..]] {
        let mut row = external(Training, id(2), longer.as_bytes());
        row.source_tokens = streams;
        blocked(
            tools.run(input(&objects, &rows, vec![row], &[], &origins), BUDGET),
            FamilyBlock::FamilyOverlap,
        );
    }

    let objects = Preimages::new();
    let origins = [evidence(Control, id(1)), evidence(Control, id(2))];
    for whitespace in [
        "\t",
        "\n",
        "\u{000b}",
        "\u{000c}",
        "\r",
        "\r\n",
        " ",
        "\r\n\u{000b}  \t",
        "\u{0085}",
        "\u{00a0}",
        "\u{2003}",
        "\u{2028}",
        "\u{2029}",
    ] {
        let text = format!("{whitespace}chalk{whitespace}bottle{whitespace}");
        let records = vec![
            external(Control, id(1), b"chalk bottle"),
            external(Control, id(2), text.as_bytes()),
        ];
        let outcome = tools.run(input(&objects, &[], records, &[], &origins), BUDGET);
        if whitespace.is_ascii() {
            blocked(outcome, FamilyBlock::ExactCopyCheck);
        } else {
            assert_eq!(
                outcome.unwrap().catalog().families().len(),
                2,
                "{whitespace:?}"
            );
        }
    }
}

fn check_each_role(tools: &Tools) {
    let mut objects = Preimages::new();
    let texts = [b"plum".as_slice(), b"ivory"];
    let distinct = [
        [verbatim(&mut objects, texts[0])],
        [verbatim(&mut objects, texts[1])],
    ];
    let documents = std::array::from_fn::<_, 2, _>(|i| {
        document(&mut objects, &tools.tokenizer, &distinct[i], texts[i])
    });
    for role in ROLES {
        let origins = [evidence(role, id(1)), evidence(role, id(2))];
        let typed_role = [Proposed, Retained, Retired].contains(&role);
        let row = |member, i: usize| CatalogRecord {
            document: (role == Retired).then_some(documents[i]),
            ..typed(role, member, &distinct[i])
        };
        let rows = [row(1, 0), row(2, 1)];
        let duplicate = [row(1, 0), row(2, 0)];
        let data = |copy| {
            if typed_role {
                input(
                    &objects,
                    if copy { &duplicate } else { &rows },
                    vec![],
                    &[],
                    &origins,
                )
            } else {
                input(
                    &objects,
                    &[],
                    vec![
                        external(role, id(1), b"plum"),
                        external(role, id(2), if copy { b" plum\r" } else { b"ivory" }),
                    ],
                    &[],
                    &origins,
                )
            }
        };
        let good = tools.run(data(false), BUDGET).unwrap();
        assert_eq!(
            good.catalog().families().len(),
            if role == Excluded { 0 } else { 2 }
        );
        blocked(tools.run(data(true), BUDGET), FamilyBlock::ExactCopyCheck);
        if role != Excluded {
            let mut denied = origins;
            denied[0].finding = OriginFinding::DeveloperOutput;
            let mut changed = data(false);
            changed.origins = &denied;
            invalid(tools.run(changed, BUDGET), "ineligible inventory origin");
        }

        // Every role has its own exact count, including when a second row
        // belongs to the same historical identity or exclusion store.
        let frozen = inventory_manifest(&data(false), &mut { BUDGET.reconciliation }).unwrap();
        let index = ROLES.iter().position(|&entry| entry == role).unwrap();
        for count in [1, 2, 3] {
            let mut changed = frozen;
            changed.roles[index].as_mut().unwrap().count = count;
            let review = Rehearsal::approve(&changed);
            let result = review_inventory(
                data(false),
                review.approval(&changed),
                &tools.tokenizer,
                BUDGET,
                &tools.scratch.0,
            );
            if count == 2 {
                assert!(contributor_verdict(&result));
            } else {
                invalid(result, "inventory role count differs");
            }
        }
    }
}

fn shingles(ids: &[u32]) -> BTreeSet<&[u32]> {
    if ids.is_empty() {
        return BTreeSet::new();
    }
    ids.windows(13.min(ids.len())).collect()
}

fn intersections(a: &[u32], b: &[u32]) -> (u128, u128, u128) {
    let a = shingles(a);
    let b = shingles(b);
    (
        a.intersection(&b).count() as u128,
        a.union(&b).count() as u128,
        a.len().min(b.len()) as u128,
    )
}

fn oracle(streams: &[(Hash, &[u32])]) -> BTreeMap<(Hash, Hash), ShingleReason> {
    let mut passing = BTreeMap::<_, ShingleReason>::new();
    for (i, &(left, a)) in streams.iter().enumerate() {
        for &(right, b) in &streams[i + 1..] {
            if left == right {
                continue;
            }
            let (intersection, union, min) = intersections(a, b);
            let jaccard = intersection != 0 && 5 * intersection >= 4 * union;
            let containment = intersection != 0 && 10 * intersection >= 9 * min;
            if jaccard || containment {
                let reason = passing
                    .entry((left.min(right), left.max(right)))
                    .or_default();
                reason.jaccard |= jaccard;
                reason.containment |= containment;
            }
        }
    }
    passing
}

fn recorded_pairs(streams: &[(Hash, &[u32])]) -> BTreeMap<(Hash, Hash), ShingleReason> {
    let mut result = BTreeMap::new();
    find_shingle_pairs::visit_with_limits(
        streams.to_vec(),
        ShingleBudget {
            work: u64::MAX,
            workspace_bytes: usize::MAX,
            pair_bytes: usize::MAX,
        },
        None,
        |&first, &second, reason| {
            assert!(result.insert((first, second), reason).is_none());
            Ok(())
        },
    )
    .unwrap();
    result
}

fn pair_result(tools: &Tools, a: &[u32], b: &[u32], reason: Option<ShingleReason>) {
    let objects = Preimages::new();
    let arrays = [[a], [b]];
    let mut rows = vec![
        external(Audit, id(2), b"wool ribbon"),
        external(Audit, id(1), b"slate button"),
    ];
    let origins = [evidence(Audit, id(1)), evidence(Audit, id(2))];
    for (row, streams) in rows.iter_mut().zip(&arrays) {
        row.source_tokens = streams;
    }
    let streams = [(id(2), a), (id(1), b)];
    let expected = oracle(&streams);
    assert_eq!(expected.get(&(id(1), id(2))).copied(), reason);
    assert_eq!(recorded_pairs(&streams), expected);
    let mut reviewed = tools
        .run(input(&objects, &[], rows, &[], &origins), BUDGET)
        .unwrap();
    assert_eq!(
        reviewed.catalog().families().len(),
        if reason.is_some() { 1 } else { 2 }
    );
    assert_eq!(
        transcript(&mut reviewed),
        reason
            .into_iter()
            .map(|reason| {
                (
                    id(1),
                    id(2),
                    1,
                    u8::from(reason.jaccard) | (u8::from(reason.containment) << 1),
                )
            })
            .collect::<Vec<_>>()
    );
}

fn exact_tuple_pair(first: u32, second: u32, common: u32) -> (Vec<u32>, Vec<u32>) {
    let shared = 30_000..30_012 + common;
    (
        shared
            .clone()
            .chain(40_000..40_000 + first - common)
            .collect(),
        shared.chain(50_000..50_000 + second - common).collect(),
    )
}

fn check_tuple_thresholds(tools: &Tools) {
    for length in [12, 13, 14] {
        let a = (0..length).collect::<Vec<_>>();
        let b = (0..=length).collect::<Vec<_>>();
        assert_eq!(shingles(&a).len(), if length == 14 { 2 } else { 1 });
        pair_result(
            tools,
            &a,
            &b,
            match length {
                12 => None,
                13 | 14 => Some(ShingleReason {
                    jaccard: false,
                    containment: true,
                }),
                _ => unreachable!(),
            },
        );
    }
    assert!(shingles(&[]).is_empty());
    assert_eq!(shingles(&[8]), BTreeSet::from([&[8][..]]));
    assert_ne!(shingles(&[8]), shingles(&[8, 8]));
    for length in 1..13 {
        let values = (0..length).collect::<Vec<_>>();
        let other = (1..=length).collect::<Vec<_>>();
        assert_eq!(shingles(&values), BTreeSet::from([values.as_slice()]));
        assert!(recorded_pairs(&[(id(1), &values), (id(2), &other)]).is_empty());
        assert_eq!(
            recorded_pairs(&[(id(1), &values), (id(2), &values)]).len(),
            1
        );
    }

    for (first, second, common) in [(179, 180, 159), (180, 180, 160), (180, 181, 161)] {
        let (a, b) = exact_tuple_pair(first, second, common);
        assert_eq!(
            (shingles(&a).len(), shingles(&b).len()),
            (first as usize, second as usize)
        );
        assert_eq!(
            intersections(&a, &b),
            (common.into(), 200, first.min(second).into())
        );
        pair_result(
            tools,
            &a,
            &b,
            (common >= 160).then_some(ShingleReason {
                jaccard: true,
                containment: false,
            }),
        );
    }
    for common in [8, 9, 10] {
        let (a, b) = exact_tuple_pair(10, 20, common);
        assert_eq!(
            intersections(&a, &b),
            (common.into(), u128::from(30 - common), 10)
        );
        pair_result(
            tools,
            &a,
            &b,
            (common >= 9).then_some(ShingleReason {
                jaccard: false,
                containment: true,
            }),
        );
    }
}

fn check_exhaustive_oracle(tools: &Tools) {
    let objects = Preimages::new();
    let raw = [
        b"ruby spool".as_slice(),
        b"granite seed",
        b"bamboo lever",
        b"ochre coil",
        b"canvas lid",
    ];
    let tokens = [
        (800..832).collect::<Vec<_>>(),
        (802..834).collect(),
        (804..836).collect(),
        (110..123).collect(),
        (110..124).collect(),
    ];
    let extra = (160..172).collect::<Vec<_>>();
    let streams = [
        vec![tokens[0].as_slice()],
        vec![tokens[1].as_slice(), extra.as_slice()],
        vec![tokens[2].as_slice()],
        vec![tokens[3].as_slice()],
        vec![tokens[4].as_slice()],
    ];
    for role in [Training, Control, Audit, Excluded] {
        for order in [[4, 17, 2, 20, 6], [90, 14, 7, 6, 2], [11, 12, 13, 14, 15]] {
            let ids = order.map(id);
            let mut rows = (0..5)
                .map(|i| {
                    let mut row = external(role, ids[i], raw[i]);
                    row.source_tokens = &streams[i];
                    row
                })
                .collect::<Vec<_>>();
            rows.rotate_right(2);
            let origins = ids.map(|member| evidence(role, member));
            let complete = ids
                .iter()
                .zip(&streams)
                .flat_map(|(&member, streams)| streams.iter().map(move |&tokens| (member, tokens)))
                .collect::<Vec<_>>();
            let expected = oracle(&complete);
            assert_eq!(expected.len(), 3);
            assert_eq!(recorded_pairs(&complete), expected);

            let mut graph = [[false; 5]; 5];
            for i in 0..5 {
                for j in 0..5 {
                    graph[i][j] =
                        i == j || expected.contains_key(&(ids[i].min(ids[j]), ids[i].max(ids[j])));
                }
            }
            for through in 0..5 {
                for i in 0..5 {
                    for j in 0..5 {
                        graph[i][j] |= graph[i][through] && graph[through][j];
                    }
                }
            }
            let mut reviewed = tools
                .run(input(&objects, &[], rows, &[], &origins), BUDGET)
                .unwrap();
            let wanted = expected
                .into_iter()
                .map(|((a, b), reason)| {
                    (
                        a,
                        b,
                        1,
                        u8::from(reason.jaccard) | (u8::from(reason.containment) << 1),
                    )
                })
                .collect::<Vec<_>>();
            assert_eq!(transcript(&mut reviewed), wanted);
            let families = reviewed.catalog().families();
            if role == Excluded {
                assert!(families.is_empty());
            } else {
                assert_eq!(families.len(), 2);
                for i in 0..5 {
                    let mut members = (0..5)
                        .filter(|&j| graph[i][j])
                        .map(|j| ids[j])
                        .collect::<Vec<_>>();
                    members.sort_unstable();
                    let observed = families
                        .iter()
                        .find(|family| family.members.contains(&ids[i]))
                        .unwrap();
                    assert_eq!(observed.members, members);
                    assert_eq!(
                        observed.label,
                        (0..5)
                            .filter(|&j| graph[i][j])
                            .map(|j| original_blob_id(raw[j]))
                            .min()
                            .unwrap()
                    );
                }
            }
        }
    }

    let wrapper = (700..750).collect::<Vec<_>>();
    let wrapped = [
        [wrapper.as_slice(), &[601]].concat(),
        [wrapper.as_slice(), &[602]].concat(),
    ];
    assert_eq!(
        recorded_pairs(&[(id(1), &wrapped[0]), (id(2), &wrapped[1])]).len(),
        1
    );
    pair_result(tools, &[601], &[602], None);
    println!(
        "Exhaustive oracle matched three edges and two transitive components across ID permutations"
    );
}

fn check_exact_arrays(tools: &Tools) {
    let objects = Preimages::new();
    let tokens = [150, 151, 152];
    let other = [160, 161, 162];
    let originals = [&b"purple sheet"[..], b"torn sail"];
    let repeated = [tokens.as_slice(), tokens.as_slice()];
    let only = [tokens.as_slice()];
    let control = [other.as_slice()];
    let evidence = [evidence(Control, id(1)), evidence(Control, id(2))];
    let mut work = tools.scratch.file("exact-matrix");
    for placement in [0, 1, 2, 3] {
        let rows = |copy| {
            let mut left = external(Control, id(1), originals[0]);
            let mut right = external(Control, id(2), originals[1]);
            if placement & 2 == 0 {
                left.source_tokens = &only;
            } else {
                left.entry.tokens = Some(&tokens);
            }
            let (right_source, right_tokens) = if copy {
                (&only, &tokens)
            } else {
                (&control, &other)
            };
            if placement & 1 == 0 {
                right.source_tokens = right_source;
            } else {
                right.entry.tokens = Some(right_tokens);
            }
            vec![left, right]
        };
        let good = tools
            .run(input(&objects, &[], rows(false), &[], &evidence), BUDGET)
            .unwrap();
        assert_eq!(good.catalog().families().len(), 2);
        for index_bytes in [0, usize::MAX] {
            let mut budget = BUDGET;
            budget.catalog.family.index_bytes = index_bytes;
            blocked(
                tools.run(input(&objects, &[], rows(true), &[], &evidence), budget),
                FamilyBlock::ExactCopyCheck,
            );
            let mut joins = 0;
            let result = review_catalog(
                input(&objects, &[], rows(true), &[], &evidence).catalog,
                &tools.tokenizer,
                budget.catalog,
                &mut work,
                &mut tools.scratch.disk(u64::MAX),
                |_, _, _| {
                    joins += 1;
                    Ok(())
                },
            );
            blocked(result, FamilyBlock::ExactCopyCheck);
            assert_eq!(joins, 0);
            assert_eq!(work.metadata().unwrap().len(), 0);
        }
    }
    let mut row = external(Control, id(1), originals[0]);
    row.source_tokens = &repeated;
    row.entry.tokens = Some(&tokens);
    let mut reviewed = tools
        .run(input(&objects, &[], vec![row], &[], &evidence[..1]), BUDGET)
        .unwrap();
    assert_eq!(reviewed.catalog().families().len(), 1);
    assert!(transcript(&mut reviewed).is_empty());
}

fn check_failed_postings(tools: &Tools) {
    let objects = Preimages::new();
    for count in [512u32, 1024] {
        let originals = (0..count)
            .map(|i| format!("distinct original {i}"))
            .collect::<Vec<_>>();
        let tokens = (0..count)
            .map(|i| (0..13).chain(13 + 9 * i..22 + 9 * i).collect::<Vec<_>>())
            .collect::<Vec<_>>();
        let streams = tokens
            .iter()
            .map(|tokens| [tokens.as_slice()])
            .collect::<Vec<_>>();
        let rows = || {
            (0..count as usize)
                .map(|i| {
                    let mut row = external(Control, id(i as u32), originals[i].as_bytes());
                    row.source_tokens = &streams[i];
                    row
                })
                .rev()
                .collect::<Vec<_>>()
        };
        let count = u64::from(count);
        let work = 11 * count + count * (count - 1);
        assert_eq!(work, if count == 512 { 267_264 } else { 1_058_816 });

        let lower = |available| {
            review_families(
                rows(),
                &[],
                FamilyBudget {
                    work: available,
                    pair_bytes: 0,
                    ..BUDGET.catalog.family
                },
                None,
                |_, _, _| panic!("the shared postings produce zero qualifying pairs"),
            )
        };
        for available in [0, 1, work - 1] {
            assert!(
                lower(available)
                    .unwrap_err()
                    .to_string()
                    .contains("shingle work budget exhausted")
            );
        }
        let wanted = lower(work).unwrap();
        assert_eq!(lower(work + 1).unwrap(), wanted);
        assert!(matches!(wanted, FamilyReview::Passed(families) if families.len() as u64 == count));

        let mut unique = BTreeSet::new();
        for text in &originals {
            let ids = tools.tokenizer.encode_bytes(text.as_bytes()).unwrap();
            assert!((1..13).contains(&ids.len()));
            assert!(unique.insert(ids));
        }
        // The replay also charges one stream and one short tuple for
        // every original. Their tuples cannot match the 13-ID postings.
        let joined_work = work + 2 * count;
        let evidence = (0..count as u32)
            .map(|i| evidence(Control, id(i)))
            .collect::<Vec<_>>();
        let mut budget = BUDGET;
        budget.catalog.family.pair_bytes = 0;
        budget.catalog.family.work = joined_work - 1;
        incomplete(
            tools.run(input(&objects, &[], rows(), &[], &evidence), budget),
            "shingle work budget exhausted",
        );
        budget.catalog.family.work += 1;
        let mut exact = tools
            .run(input(&objects, &[], rows(), &[], &evidence), budget)
            .unwrap();
        budget.catalog.family.work += 1;
        let mut above = tools
            .run(input(&objects, &[], rows(), &[], &evidence), budget)
            .unwrap();
        assert!(transcript(&mut exact).is_empty() && transcript(&mut above).is_empty());
        assert_eq!(exact.catalog().families(), above.catalog().families());
        assert_eq!(exact.catalog().families().len() as u64, count);
        println!(
            "{count} control rows require {work} enumeration units and {joined_work} through the join with zero pair bytes"
        );
    }
}

fn demand(passes: impl FnMut(usize) -> bool) -> usize {
    demand_with_upper(passes, 1 << 20)
}

fn demand_with_upper(mut passes: impl FnMut(usize) -> bool, mut upper: usize) -> usize {
    let mut lower = 0;
    assert!(!passes(lower) && passes(upper));
    while upper - lower > 1 {
        let middle = lower + (upper - lower) / 2;
        if passes(middle) {
            upper = middle;
        } else {
            lower = middle;
        }
    }
    upper
}

fn check_limits_and_scratch(tools: &Tools) {
    type Meter<T> = fn(&mut T) -> &mut usize;

    let scratch = Scratch::new();
    let objects = Preimages::new();
    let (a, b) = exact_tuple_pair(4, 5, 4);
    let streams = [[a.as_slice()], [b.as_slice()]];
    let evidence = [evidence(Control, id(1)), evidence(Control, id(2))];
    let links = [link(2, 1, Translation)];
    let data = || {
        let mut a = external(Control, id(1), b"strawberry lantern");
        a.source_tokens = &streams[0];
        let mut b = external(Control, id(2), b"almond crank");
        b.source_tokens = &streams[1];
        input(&objects, &[], vec![a, b], &links, &evidence)
    };
    let frozen = inventory_manifest(&data(), &mut { BUDGET.reconciliation }).unwrap();
    let authority = Rehearsal::approve(&frozen);
    let run = |budget| {
        review_inventory(
            data(),
            authority.approval(&frozen),
            &tools.tokenizer,
            budget,
            &scratch.0,
        )
    };
    let mut baseline = run(BUDGET).unwrap();
    let expected = vec![(id(1), id(2), 0, 2), (id(1), id(2), 1, 3)];
    assert_eq!(transcript(&mut baseline), expected);
    let same = |mut outcome: ReviewedInventory<'_>| {
        assert_eq!(transcript(&mut outcome), expected);
        assert_eq!(outcome.catalog().families(), baseline.catalog().families());
    };

    let mut spent = BUDGET.reconciliation;
    authority.review.references(&mut spent).unwrap();
    inventory_manifest(&data(), &mut spent).unwrap();
    let reconciliation: [(usize, &str, Meter<InventoryLimits>); 4] = [
        (
            usize::MAX - spent.rows + authority.authority.contributors.len(),
            "inventory reconciliation rows",
            |limits| &mut limits.rows,
        ),
        (
            usize::MAX - spent.content_bytes,
            "inventory reconciliation bytes",
            |limits| &mut limits.content_bytes,
        ),
        (
            usize::MAX - spent.evidence_bytes,
            "inventory evidence bytes",
            |limits| &mut limits.evidence_bytes,
        ),
        (
            usize::MAX - spent.retained_bytes,
            "inventory retained bytes",
            |limits| &mut limits.retained_bytes,
        ),
    ];
    for (count, name, field) in reconciliation {
        let supplied = |value| {
            let mut budget = BUDGET;
            *field(&mut budget.reconciliation) = value;
            run(budget)
        };
        incomplete(supplied(count - 1), name);
        same(supplied(count).unwrap());
        same(supplied(count + 1).unwrap());
        println!("{name}: {count}");
    }

    let fields: [(&str, Meter<CatalogLimits>); 6] = [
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
    let mut work = scratch.file("measure");
    for (name, field) in fields {
        let count = demand(|limit| {
            let mut budget = BUDGET.catalog;
            *field(&mut budget.preparation) = limit;
            review_catalog(
                data().catalog,
                &tools.tokenizer,
                budget,
                &mut work,
                &mut scratch.disk(u64::MAX),
                |_, _, _| Ok(()),
            )
            .is_ok()
        });
        let supplied = |value| {
            let mut budget = BUDGET;
            *field(&mut budget.catalog.preparation) = value;
            run(budget)
        };
        incomplete(supplied(count - 1), name);
        same(supplied(count).unwrap());
        same(supplied(count + 1).unwrap());
        println!("{name}: {count}");
    }

    let fields: [(&str, &str, Meter<FamilyBudget>); 3] = [
        ("index bytes", "catalog family scratch bytes", |limits| {
            &mut limits.index_bytes
        }),
        ("pair bytes", "catalog family scratch bytes", |limits| {
            &mut limits.pair_bytes
        }),
        ("workspace bytes", "workspace budget", |limits| {
            &mut limits.workspace_bytes
        }),
    ];
    for (name, refusal, field) in fields {
        let mut memory = BUDGET;
        memory.family_disk_bytes = 0;
        let count = demand(|value| {
            let mut budget = memory.catalog;
            *field(&mut budget.family) = value;
            review_catalog(
                data().catalog,
                &tools.tokenizer,
                budget,
                &mut work,
                &mut scratch.disk(0),
                |_, _, _| Ok(()),
            )
            .is_ok()
        });
        let supplied = |value, mut budget: InventoryBudget| {
            *field(&mut budget.catalog.family) = value;
            run(budget)
        };
        incomplete(supplied(count - 1, memory), refusal);
        same(supplied(count, memory).unwrap());
        same(supplied(count + 1, memory).unwrap());
        if name != "workspace bytes" {
            for value in [0, 1, count - 1, count, count + 1] {
                same(supplied(value, BUDGET).unwrap());
            }
        }
        println!("family {name}: {count}");
    }

    let mut spill = BUDGET;
    spill.catalog.family.index_bytes = 0;
    spill.catalog.family.pair_bytes = 0;
    let extent = demand(|bytes| {
        let mut ledger = scratch.disk(bytes as u64);
        let result = review_catalog(
            data().catalog,
            &tools.tokenizer,
            spill.catalog,
            &mut work,
            &mut ledger,
            |_, _, _| Ok(()),
        );
        assert_eq!(ledger.remaining(), bytes as u64);
        assert_eq!(work.metadata().unwrap().len(), 0);
        result.is_ok()
    }) as u64;
    spill.family_disk_bytes = extent - 1;
    incomplete(run(spill), "catalog family scratch bytes");
    for bytes in [extent, extent + 1] {
        spill.family_disk_bytes = bytes;
        same(run(spill).unwrap());
    }
    let joins = (JOIN_BYTES * expected.len()) as u64;
    spill.transcript_bytes = joins - 1;
    incomplete(run(spill), "inventory transcript bytes");
    for bytes in [joins, joins + 1] {
        spill.transcript_bytes = bytes;
        same(run(spill).unwrap());
    }

    let missing = review_inventory(
        data(),
        authority.approval(&frozen),
        &tools.tokenizer,
        BUDGET,
        &scratch.0.join("absent"),
    );
    assert!(matches!(
        missing,
        Err(ReviewError::Incomplete(error)) if error.kind() == io::ErrorKind::NotFound
    ));
    let mut append = scratch.open_file("append", true);
    let mut disk = scratch.disk(u64::MAX);
    let append_result = review_catalog(
        data().catalog,
        &tools.tokenizer,
        spill.catalog,
        &mut append,
        &mut disk,
        |_, _, _| panic!("append-mode review cannot reach a join"),
    );
    #[cfg(unix)]
    incomplete(append_result, "append mode");
    #[cfg(windows)]
    assert!(matches!(
        append_result,
        Err(ReviewError::Incomplete(error))
            if matches!(error.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidInput)
    ));
    assert_eq!(append.metadata().unwrap().len(), 0);

    struct ShortWriter {
        remaining: usize,
    }
    impl Write for ShortWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let written = data.len().min(self.remaining);
            self.remaining -= written;
            Ok(written)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut output = Transcript::new(
        ShortWriter {
            remaining: JOIN_BYTES + 7,
        },
        joins,
    );
    incomplete(
        review_catalog(
            data().catalog,
            &tools.tokenizer,
            spill.catalog,
            &mut work,
            &mut disk,
            |first, second, reason| output.join(first, second, reason),
        ),
        "failed to write whole buffer",
    );
    assert_eq!(work.metadata().unwrap().len(), 0);
    assert_eq!(disk.remaining(), u64::MAX);
    same(run(spill).unwrap());

    for bytes in [joins - 1, joins, joins + 1] {
        assert_eq!(transcript_end(0, bytes, joins).is_ok(), bytes <= joins);
    }
    for bytes in [i64::MAX as u64 - 1, i64::MAX as u64, i64::MAX as u64 + 1] {
        assert_eq!(
            transcript_end(0, bytes, u64::MAX).is_ok(),
            bytes <= i64::MAX as u64
        );
    }
    assert!(transcript_end(u64::MAX, 1, u64::MAX).is_err());
    let mut zero = 0;
    assert!(CatalogLimits::charge(&mut zero, 1, 1, "checked").is_err());
    assert!(CatalogLimits::charge(&mut zero, 0, 1, "checked").is_ok());
    let mut remaining = usize::MAX;
    assert!(CatalogLimits::charge(&mut remaining, usize::MAX, 2, "checked").is_err());
    assert_eq!(remaining, usize::MAX);
    assert!(CatalogLimits::charge(&mut remaining, 1, 1, "checked").is_ok());
    assert_eq!(remaining, usize::MAX - 1);

    // The baseline review owns a delete-on-close transcript.
    drop(baseline);
    assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 2);
    println!("family scratch: {extent} bytes; complete transcript: {joins} bytes");
}

#[test]
fn pilot_families_independent_review() {
    let directory = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer"),
        PathBuf::from,
    );
    let tools = Tools {
        tokenizer: Tokenizer::load(&directory).expect("pinned profile 0 tokenizer"),
        importer: Importer::load(&directory).expect("pinned profile 0 form importer"),
        scratch: Scratch::new(),
    };
    check_reconciliation(&tools);
    check_components(&tools);
    check_transformed_and_normalized(&tools);
    check_each_role(&tools);
    check_tuple_thresholds(&tools);
    check_exhaustive_oracle(&tools);
    check_exact_arrays(&tools);
    check_limits_and_scratch(&tools);
    check_failed_postings(&tools);
}

#[test]
fn rendered_behavior_suite_is_compared_and_pinned() {
    let path = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tools = Tools {
        tokenizer: Tokenizer::load(&path).unwrap(),
        importer: Importer::load(&path).unwrap(),
        scratch: Scratch::new(),
    };
    let suffix = tools.tokenizer.decode(&nacre_text::GUARD_SUFFIX).unwrap();
    let answer = tools
        .tokenizer
        .decode(&[34, nacre_text::END_OF_TEXT])
        .unwrap();
    let first = format!("green kite{suffix}");
    let other = format!("pink chair{suffix}");
    let raw = format!("{first}{other}{answer}");
    let mut objects = Preimages::new();
    let sources = [verbatim(&mut objects, raw.as_bytes())];
    let other_sources = [verbatim(&mut objects, other.as_bytes())];
    let other_document = document(
        &mut objects,
        &tools.tokenizer,
        &other_sources,
        other.as_bytes(),
    );
    let catalog = [CatalogRecord {
        candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
        ..typed(Proposed, 1, &sources)
    }];
    let variants = [prefixes::Variant {
        id: id(1),
        sources: &sources,
    }];
    let answer_range = first.len() + other.len()..raw.len();
    let derive = |prompt: &str, start| {
        behavior_suite(
            original_blob_id(raw.as_bytes()),
            sources[0],
            tools.tokenizer.encode(prompt).unwrap(),
            start..start + prompt.len(),
            answer_range.clone(),
            &variants,
        )
    };
    let (clean, clean_recipe) = derive(&first, 0);
    let (copy, copy_recipe) = derive(&other, first.len());
    let clean_pin = [supplied_suite(&clean, &variants, &clean_recipe)];
    let copy_pin = [supplied_suite(&copy, &variants, &copy_recipe)];
    let Body::Guard(copied_guard) = &copy.body else {
        unreachable!();
    };
    assert_eq!(
        copied_guard.prompt.as_slice(),
        tools.tokenizer.encode(&other).unwrap()
    );
    assert_eq!(
        &raw.as_bytes()[first.len()..answer_range.start],
        other.as_bytes()
    );

    let origins = [evidence(Proposed, id(1)), evidence(Training, id(2))];
    let training = || {
        input(
            &objects,
            &catalog,
            vec![external(Training, id(2), other.as_bytes())],
            &[],
            &origins,
        )
    };
    invalid(tools.run(training(), BUDGET), "missing reviewed suite pin");
    let with_pins = |pins| {
        let mut data = training();
        data.catalog.suites = pins;
        data
    };
    let freeze =
        inventory_manifest(&with_pins(&clean_pin[..]), &mut { BUDGET.reconciliation }).unwrap();
    assert_eq!(freeze.suites.count, 1);
    let reviewed = tools.run(with_pins(&clean_pin), BUDGET).unwrap();
    assert_eq!(
        reviewed
            .catalog()
            .problems(clean_pin.to_vec(), LIMITS)
            .unwrap(),
        std::slice::from_ref(&clean)
    );
    println!("clean prompt: reconciliation accepted, selection accepted");

    let auth = Rehearsal::approve(&freeze);
    invalid(
        review_inventory(
            with_pins(&copy_pin),
            auth.approval(&freeze),
            &tools.tokenizer,
            BUDGET,
            &tools.scratch.0,
        ),
        "inventory suite pins differ",
    );
    blocked(
        tools.run(with_pins(&copy_pin), BUDGET),
        FamilyBlock::ExactCopyCheck,
    );
    invalid(
        reviewed.catalog().problems(copy_pin.to_vec(), LIMITS),
        "catalog suite pin differs",
    );
    println!(
        "byte- and ID-identical training prompt: reconciliation ExactCopyCheck, selection pin differs"
    );

    // The other span renders successfully when it is itself approved and
    // the conflicting training record is absent.
    let mut independent = input(&objects, &catalog, vec![], &[], &origins[..1]);
    independent.catalog.suites = &copy_pin;
    let independent = tools.run(independent, BUDGET).unwrap();
    assert_eq!(
        independent
            .catalog()
            .problems(copy_pin.to_vec(), LIMITS)
            .unwrap(),
        std::slice::from_ref(&copy)
    );

    let split_recipe = guard_recipe(
        &clean,
        &variants,
        &[
            prefixes::Span {
                source: sources[0],
                range: 0..5,
                join: "",
            },
            prefixes::Span {
                source: sources[0],
                range: 5..first.len(),
                join: "",
            },
        ],
        prefixes::Render::Extract,
        &[prefixes::Span {
            source: sources[0],
            range: answer_range,
            join: "",
        }],
    );
    let equivalent = [supplied_suite(&clean, &variants, &split_recipe)];
    let mut equivalent_data = training();
    equivalent_data.catalog.suites = &equivalent;
    assert!(tools.run(equivalent_data, BUDGET).is_ok());
    invalid(
        reviewed.catalog().problems(equivalent.to_vec(), LIMITS),
        "catalog suite pin differs",
    );

    let mut wrong_wire = clean_pin[0].clone();
    wrong_wire.wire.clone_from(&copy_pin[0].wire);
    let wrong = [wrong_wire];
    let mut wrong_data = training();
    wrong_data.catalog.suites = &wrong;
    assert!(matches!(
        tools.run(wrong_data, BUDGET),
        Err(ReviewError::InvalidSuite(prefixes::Failure {
            cause: Error::WrongCopy(key),
            ..
        })) if key == clean_pin[0].review.problem
    ));

    let ids = [copied_guard.prompt.as_slice()];
    let token_only = FamilyRecord {
        source_tokens: &ids,
        ..external(Training, id(2), b"the training bytes are different")
    };
    let mut token_data = input(&objects, &catalog, vec![token_only], &[], &origins);
    token_data.catalog.suites = &copy_pin;
    blocked(tools.run(token_data, BUDGET), FamilyBlock::ExactCopyCheck);

    let completion = format!("\tgreen\r\nkite{suffix}{answer} ");
    let clean_completion = format!("{first}{answer}");
    assert_ne!(
        tools.tokenizer.encode(&completion).unwrap(),
        tools.tokenizer.encode(&clean_completion).unwrap(),
    );
    let mut completion_data = input(
        &objects,
        &catalog,
        vec![external(Training, id(2), completion.as_bytes())],
        &[],
        &origins,
    );
    completion_data.catalog.suites = &clean_pin;
    blocked(
        tools.run(completion_data, BUDGET),
        FamilyBlock::ExactCopyCheck,
    );

    type Meter = fn(&mut CatalogLimits) -> &mut usize;
    let meters: [(&str, Meter); 3] = [
        ("catalog input bytes", |limits| &mut limits.bytes),
        ("catalog tokenization bytes", |limits| {
            &mut limits.tokenization_bytes
        }),
        ("catalog retained bytes", |limits| {
            &mut limits.retained_bytes
        }),
    ];
    for (name, field) in meters {
        let run = |remaining| {
            let mut budget = BUDGET;
            *field(&mut budget.catalog.preparation) = remaining;
            tools.run(with_pins(&clean_pin), budget)
        };
        let boundary = demand(|limit| run(limit).is_ok());
        incomplete(run(boundary - 1), name);
        for limit in [boundary, boundary + 1] {
            assert_eq!(
                run(limit).unwrap().catalog().families(),
                reviewed.catalog().families()
            );
        }
        println!(
            "suite {name}: {} refused, {boundary} and {} passed",
            boundary - 1,
            boundary + 1
        );
    }

    for role in [Control, Audit, Excluded] {
        let origins = [evidence(Proposed, id(1)), evidence(role, id(2))];
        let mut data = input(
            &objects,
            &catalog,
            vec![external(role, id(2), other.as_bytes())],
            &[],
            &origins,
        );
        data.catalog.suites = &copy_pin;
        blocked(tools.run(data, BUDGET), FamilyBlock::ExactCopyCheck);
    }
    for role in [Proposed, Retained, Retired] {
        let origins = [evidence(Proposed, id(1)), evidence(role, id(2))];
        let rows = [
            CatalogRecord { ..catalog[0] },
            CatalogRecord {
                document: (role == Retired).then_some(other_document),
                ..typed(role, 2, &other_sources)
            },
        ];
        let mut data = input(&objects, &rows, vec![], &[], &origins);
        data.catalog.suites = &copy_pin;
        blocked(tools.run(data, BUDGET), FamilyBlock::ExactCopyCheck);
    }
}

#[test]
fn archived_originals_follow_reviewed_spans() {
    use prefixes::{ChatForm, Render, Span};

    let dir = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tools = Tools {
        tokenizer: Tokenizer::load(&dir).unwrap(),
        importer: Importer::load(&dir).unwrap(),
        scratch: Scratch::new(),
    };
    let t = &tools.tokenizer;
    let stop = nacre_text::END_OF_TEXT;
    let outside = [
        "Bring fifteen optical lenses to the north entrance before Tuesday and ask the clerk for a receipt.",
        "Collect hundreds of painted tiles beside the library window after the morning service bell rings.",
    ];
    let instruction = "For each function call, output the function name and arguments within the following XML format:";
    let descriptions = [("Forecast", "Rain"), ("Shipping", "Port")].map(|(tool, question)| {
        serde_json::json!({"tools":[{"name":tool,"defer_loading":true}],
            "messages":[{"role":"user","content":question}],"add_generation_prompt":true})
        .to_string()
    });
    let prompts = descriptions.each_ref().map(|json| {
        let (_, ids) = t.render_and_encode_chat_json(json.as_bytes()).unwrap();
        t.guard_prompt(&ids).unwrap()
    });
    let fixed = prompts[0]
        .windows(13)
        .find_map(|ids| {
            let text = t.decode(ids).ok()?;
            instruction.contains(&text).then_some(text)
        })
        .unwrap();

    for split in [true, false] {
        let mut objects = Preimages::new();
        let inputs = std::array::from_fn::<_, 2, _>(|index| {
            let text = t.decode(&prompts[index]).unwrap();
            let answer = t.decode(&[34 + index as u32, stop]).unwrap();
            let mut original = String::new();
            let mut ranges = Vec::new();
            let width = if split { 4 } else { text.len() };
            assert!(text.is_ascii());
            for chunk in text.as_bytes().chunks(width) {
                let start = original.len();
                original.push_str(std::str::from_utf8(chunk).unwrap());
                ranges.push(start..original.len());
                original.push_str(if split { " / note / " } else { "\n" });
            }
            let start = original.len();
            original.push_str(&answer);
            let stop_range = start..original.len();
            original.push('\n');
            original.push_str(outside[index]);
            let source = verbatim(&mut objects, original.as_bytes());
            (original, [source], ranges, stop_range)
        });
        let variants = std::array::from_fn::<_, 2, _>(|index| {
            [prefixes::Variant {
                id: id(index as u32 + 1),
                sources: &inputs[index].1,
            }]
        });
        let cases = std::array::from_fn::<_, 2, _>(|index| {
            let (original, sources, ranges, answer) = &inputs[index];
            let problem = Problem {
                family: original_blob_id(original.as_bytes()),
                sources: SortedSet::new(sources.to_vec()).unwrap(),
                kind: 17,
                body: Body::Guard(Guard {
                    prompt: List::new(prompts[index].clone()).unwrap(),
                    minimum: 1,
                    check: Check::Exact(
                        SortedSet::new(vec![List::new(vec![34 + index as u32]).unwrap()]).unwrap(),
                    ),
                }),
            };
            let prompt: Vec<_> = ranges
                .iter()
                .map(|range| Span {
                    source: sources[0],
                    range: range.clone(),
                    join: "",
                })
                .collect();
            let answer = [Span {
                source: sources[0],
                range: answer.clone(),
                join: "",
            }];
            let render = Render::DescribedExtract {
                dialogue: &descriptions[index],
                form: ChatForm::Whole,
                close_thinking: true,
            };
            let described = guard_recipe(&problem, &variants[index], &prompt, render, &answer);
            let plain = guard_recipe(
                &problem,
                &variants[index],
                &prompt,
                Render::Extract,
                &answer,
            );
            (problem, described, plain)
        });
        let rows = std::array::from_fn::<_, 2, _>(|index| CatalogRecord {
            candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
            ..typed(Proposed, index as u32 + 1, &inputs[index].1)
        });
        let pins = std::array::from_fn::<_, 2, _>(|index| {
            supplied_suite(&cases[index].0, &variants[index], &cases[index].1)
        });
        let plain_pin = [supplied_suite(&cases[0].0, &variants[0], &cases[0].2)];
        let origins = [
            evidence(Training, id(3)),
            evidence(Proposed, id(1)),
            evidence(Proposed, id(2)),
        ];
        let run = |count, pins, text: &str, budget| {
            let ids = t.encode(text).unwrap();
            let mut training = external(Training, id(3), text.as_bytes());
            training.entry.rendering = Some(text.as_bytes());
            training.entry.tokens = Some(&ids);
            let mut data = input(
                &objects,
                &rows[..count],
                vec![training],
                &[],
                &origins[..count + 1],
            );
            data.catalog.suites = pins;
            tools.run(data, budget).map(|result| {
                result
                    .catalog()
                    .problems(pins.to_vec(), LIMITS)
                    .unwrap()
                    .len()
            })
        };
        assert_eq!(run(2, &pins, &fixed, BUDGET).unwrap(), 2);
        let other = t.decode(&prompts[1]).unwrap();
        assert_eq!(run(1, &pins[..1], &other, BUDGET).unwrap(), 1);
        blocked(
            run(1, &plain_pin, &fixed, BUDGET),
            FamilyBlock::FamilyOverlap,
        );
        for exact in [
            "Rain",
            inputs[0].0.as_str(),
            &t.decode(&prompts[0]).unwrap(),
        ] {
            blocked(
                run(1, &pins[..1], exact, BUDGET),
                FamilyBlock::ExactCopyCheck,
            );
        }

        let uncovered_ids = t.encode(outside[0]).unwrap();
        let uncovered = t.decode(&uncovered_ids[2..15]).unwrap();
        assert_eq!(t.encode(&uncovered).unwrap(), &uncovered_ids[2..15]);
        blocked(
            run(1, &pins[..1], &uncovered, BUDGET),
            FamilyBlock::FamilyOverlap,
        );
        if !split {
            let full_ids = t.encode(&inputs[0].0).unwrap();
            assert!(full_ids.starts_with(&prompts[0]));
            let boundary = prompts[0].len();
            let crossing = t.decode(&full_ids[boundary - 7..boundary + 6]).unwrap();
            assert_eq!(
                t.encode(&crossing).unwrap(),
                &full_ids[boundary - 7..boundary + 6]
            );
            assert_eq!(run(1, &pins[..1], &crossing, BUDGET).unwrap(), 1);
            // The archive spans are identical across the two approvals. The
            // probe crosses from the prompt into the original's following bytes.
            let initial = [evidence(Proposed, id(1))];
            let mut plain = input(&objects, &rows[..1], vec![], &[], &initial);
            plain.catalog.suites = &plain_pin;
            let first = Lineage {
                predecessor: Predecessor::First,
                retained_sources: &[],
            };
            let history = tools
                .run_lineage(plain, &first, None, BUDGET)
                .unwrap()
                .into_history()
                .unwrap();
            let retained = [CatalogRecord {
                role: Retained,
                ..rows[0]
            }];
            let origins = [evidence(Retained, id(1)), evidence(Training, id(3))];
            let next_data = |outside: Vec<_>| {
                let count = if outside.is_empty() { 1 } else { 2 };
                let mut next = input(&objects, &retained, outside, &[], &origins[..count]);
                next.catalog.suites = &pins[..1];
                next
            };
            let next = Lineage {
                predecessor: Predecessor::Reviewed {
                    history: &history,
                    suites: &plain_pin,
                },
                retained_sources: &[],
            };
            let review = prepare_inventory_review(
                &next_data(vec![]),
                &next,
                t,
                &mut { BUDGET.reconciliation },
                &mut { LIMITS },
            )
            .unwrap();
            let declarations = review.declarations();
            assert_eq!(declarations.len(), 4);
            assert_eq!(
                declarations[0].provenance,
                prefixes::Provenance::Described(ChatForm::Whole)
            );
            assert_eq!(declarations[2].provenance, prefixes::Provenance::Plain);
            let training = external(Training, id(3), crossing.as_bytes());
            blocked(
                tools.run_lineage(
                    next_data(vec![training]),
                    &next,
                    Some(history.revision()),
                    BUDGET,
                ),
                FamilyBlock::FamilyOverlap,
            );

            for (resource, field) in [
                (
                    "catalog source visits",
                    (|l: &mut CatalogLimits| &mut l.source_visits)
                        as fn(&mut CatalogLimits) -> &mut usize,
                ),
                ("catalog input bytes", |l: &mut CatalogLimits| &mut l.bytes),
                ("catalog tokenization bytes", |l: &mut CatalogLimits| {
                    &mut l.tokenization_bytes
                }),
                ("catalog retained bytes", |l: &mut CatalogLimits| {
                    &mut l.retained_bytes
                }),
            ] {
                let within = |limit| {
                    let mut budget = BUDGET;
                    *field(&mut budget.catalog.preparation) = limit;
                    run(1, &pins[..1], &fixed, budget)
                };
                let upper = *field(&mut { BUDGET.catalog.preparation });
                let limit = demand_with_upper(|limit| within(limit).is_ok(), upper);
                incomplete(within(limit - 1), resource);
                assert_eq!(within(limit).unwrap(), 1);
                assert_eq!(within(limit + 1).unwrap(), 1);
                println!("described original {resource} {limit}: refusal, pass, pass");
            }
        }
    }
}

fn coverage_tools() -> Tools {
    let dir = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    Tools {
        tokenizer: Tokenizer::load(&dir).unwrap(),
        importer: Importer::load(&dir).unwrap(),
        scratch: Scratch::new(),
    }
}

fn coverage_guard(
    kind: u8,
    original: &str,
    sources: &[Hash],
    prompt: Vec<u32>,
    answer: Vec<u32>,
) -> Problem {
    Problem {
        family: original_blob_id(original.as_bytes()),
        sources: SortedSet::new(sources.to_vec()).unwrap(),
        kind,
        body: Body::Guard(Guard {
            prompt: List::new(prompt).unwrap(),
            minimum: 1,
            check: Check::Exact(SortedSet::new(vec![List::new(answer).unwrap()]).unwrap()),
        }),
    }
}

fn check_original_probes(
    tools: &Tools,
    objects: &Preimages,
    pins: &[SuiteProblem<'_>],
    probes: &[(&str, &[u32], Option<FamilyBlock>)],
) {
    let sources = pins[0].review.variants[0].sources;
    let current = [CatalogRecord {
        candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
        ..typed(Proposed, 1, sources)
    }];
    let retired = [typed(Retired, 1, sources)];
    let current_origins = [evidence(Proposed, id(1)), evidence(Training, id(97))];
    let retired_origins = [evidence(Retired, id(1)), evidence(Training, id(97))];
    let first = Lineage {
        predecessor: Predecessor::First,
        retained_sources: &[],
    };
    let mut initial = input(objects, &current, vec![], &[], &current_origins[..1]);
    initial.catalog.suites = pins;
    let review = prepare_inventory_review(
        &initial,
        &first,
        &tools.tokenizer,
        &mut { BUDGET.reconciliation },
        &mut { LIMITS },
    )
    .unwrap();
    let history = tools
        .run_lineage(initial, &first, None, BUDGET)
        .unwrap()
        .into_history()
        .unwrap();
    let next = Lineage {
        predecessor: Predecessor::Reviewed {
            history: &history,
            suites: pins,
        },
        retained_sources: &[],
    };
    let archive = prepare_inventory_review(
        &input(objects, &retired, vec![], &[], &retired_origins[..1]),
        &next,
        &tools.tokenizer,
        &mut { BUDGET.reconciliation },
        &mut { LIMITS },
    )
    .unwrap();
    assert_eq!(review.declarations(), archive.declarations());
    assert_eq!(review.exemptions(), archive.exemptions());
    for (text, ids, expected) in probes {
        let source_tokens = [*ids];
        let training = || {
            let mut row = external(Training, id(97), text.as_bytes());
            if !ids.is_empty() {
                row.source_tokens = &source_tokens;
            }
            row
        };
        let mut proposed = input(objects, &current, vec![training()], &[], &current_origins);
        proposed.catalog.suites = pins;
        let archived = input(objects, &retired, vec![training()], &[], &retired_origins);
        let results = [
            tools.run_lineage(proposed, &first, None, BUDGET),
            tools.run_lineage(archived, &next, Some(history.revision()), BUDGET),
        ];
        for result in results {
            match (expected, result.map(|_| ())) {
                (Some(expected), Err(ReviewError::Blocked(actual))) => {
                    assert_eq!(expected, &actual)
                }
                (None, Ok(())) => {}
                (expected, actual) => panic!("for {text:?}, expected {expected:?}, got {actual:?}"),
            }
        }
    }
}

#[test]
fn dialogue_keeps_source_only_text_with_shared_blob_in_history() {
    use prefixes::{ChatForm, Render, Span};

    let tools = coverage_tools();
    let t = &tools.tokenizer;
    let passage = "Please check the temperature at the north entrance before sunrise and leave the blue door open until the last train has departed.";
    let quoted = r#"Record "north gate" before opening the two doors and then mark "all clear" on the left side of the final sheet."#;
    let outside = "A special collection of nineteenth century maps is on display in the west library beside the marble staircase every Wednesday.";
    let visible = "The freight train from Edinburgh usually arrives at the fourth platform about twenty minutes before midnight.";
    let closing = "Thank you for your message. If you have any other questions please contact our customer service team for further assistance.";
    let fixed = "For each function call, output the function name and arguments within the";
    for (json, source_text, escaped, use_rendering) in [
        (
            serde_json::json!({"tools":[{"name":"Forecast","description":passage,"defer_loading":true}],
           "messages":[{"role":"user","content":visible}],"add_generation_prompt":true}),
            passage.to_owned(),
            false,
            false,
        ),
        (
            serde_json::json!({"messages":[{"role":"user","content":quoted}],"add_generation_prompt":true}),
            quoted.replace('"', "\\\""),
            true,
            false,
        ),
        (
            serde_json::json!({"messages":[{"role":"assistant","content":format!("{passage}<think>yes</think>Open.")},
           {"role":"user","content":visible}],"add_generation_prompt":true}),
            passage.to_owned(),
            false,
            false,
        ),
        (
            serde_json::json!({"messages":[{"role":"user","content":quoted}],"add_generation_prompt":true}),
            quoted.to_owned(),
            false,
            true,
        ),
    ] {
        let json = json.to_string();
        let (rendering, ids) = t.render_and_encode_chat_json(json.as_bytes()).unwrap();
        let prompt = t.guard_prompt(&ids).unwrap();
        let answer = t.encode(closing).unwrap();
        let stopped = t
            .decode(&[answer.as_slice(), &[nacre_text::END_OF_TEXT]].concat())
            .unwrap();
        let original = format!("{json}\n{stopped}\n{outside}");
        let mut objects = Preimages::new();
        let mut provenance = vec![1, 0, 0];
        field(b"Inert source provenance.", &mut provenance);
        field(b"Inert source clearance.", &mut provenance);
        let mut sources = [
            verbatim(&mut objects, original.as_bytes()),
            source(
                &mut objects,
                original.as_bytes(),
                "2",
                "verbatim-v1",
                &provenance,
            ),
        ];
        sources.sort_unstable();
        assert_ne!(sources[0], sources[1]);
        let variants = [prefixes::Variant {
            id: id(1),
            sources: &sources,
        }];
        let problem = coverage_guard(17, &original, &sources, prompt.clone(), answer);
        let split = json.len() / 2;
        let recipe = guard_recipe_with_role(
            &problem,
            &variants,
            &[
                Span {
                    source: sources[0],
                    range: 0..split,
                    join: "",
                },
                Span {
                    source: sources[1],
                    range: split..json.len(),
                    join: "",
                },
            ],
            Render::Dialogue {
                bytes: rendering.len(),
                form: ChatForm::Whole,
                close_thinking: true,
            },
            &[Span {
                source: sources[1],
                range: json.len() + 1..json.len() + 1 + stopped.len(),
                join: "",
            }],
            Render::GenericSyntax {
                reason: "Standard closing.",
            },
        );
        let pins = [supplied_suite(&problem, &variants, &recipe)];

        let original_ids = t.encode(&original).unwrap();
        let sample_ids = t.encode(&source_text).unwrap();
        let window = sample_ids
            .windows(13)
            .find(|ids| {
                let text = t.decode(ids).unwrap();
                (!escaped || text.contains("\\\""))
                    && t.encode(&text).unwrap() == *ids
                    && use_rendering != original_ids.windows(13).any(|window| window == *ids)
            })
            .unwrap();
        assert_eq!(prompt.windows(13).any(|ids| ids == window), use_rendering);
        let sample = t.decode(window).unwrap();
        let excerpt = |text: &str| t.decode(&t.encode(text).unwrap()[..13]).unwrap();
        check_original_probes(
            &tools,
            &objects,
            &pins,
            &[
                (&sample, &[], Some(FamilyBlock::FamilyOverlap)),
                (
                    "Separate training archive.",
                    window,
                    Some(FamilyBlock::FamilyOverlap),
                ),
                (&excerpt(outside), &[], Some(FamilyBlock::FamilyOverlap)),
                (&excerpt(closing), &[], None),
                (fixed, &[], None),
                (&original, &[], Some(FamilyBlock::ExactCopyCheck)),
            ],
        );
    }
}

#[test]
fn described_fields_follow_original_order_with_repeated_parts() {
    use prefixes::{ChatForm, Render, Span};

    let tools = coverage_tools();
    let t = &tools.tokenizer;
    let a = "Before the first train arrives please collect the tickets from the red box beside the side door. ";
    let b = "After the morning rush please take the envelopes to the central post office on the other side of the river. ";
    let passage = format!("{a}{b}");
    let stop = t.decode(&[56, nacre_text::END_OF_TEXT]).unwrap();
    let original = format!("{passage}\n{stop}");
    let mut objects = Preimages::new();
    let sources = [verbatim(&mut objects, original.as_bytes())];
    let variants = [prefixes::Variant {
        id: id(1),
        sources: &sources,
    }];
    let original_ids = t.encode(&original).unwrap();
    let seam = t.encode(a.trim_end()).unwrap().len();
    let window = &original_ids[seam - 6..seam + 7];
    let sample = t.decode(window).unwrap();
    let start = passage.find(&sample).unwrap();
    assert!(start < a.len() && start + sample.len() > a.len());
    assert_eq!(t.encode(&sample).unwrap(), window);
    let control = t.decode(&original_ids[1..14]).unwrap();
    for (ranges, message, in_rendering) in [
        (
            vec![0..a.len(), a.len()..passage.len()],
            passage.clone(),
            true,
        ),
        (
            vec![a.len()..passage.len(), 0..a.len()],
            format!("{b}{a}"),
            false,
        ),
        (
            vec![a.len()..passage.len(), 0..a.len(), 0..a.len()],
            format!("{b}{a}{a}"),
            false,
        ),
    ] {
        let json = serde_json::json!({"messages":[{"role":"user","content":message}],"add_generation_prompt":true}).to_string();
        let ids = t.encode_chat_json(json.as_bytes()).unwrap();
        let prompt = t.guard_prompt(&ids).unwrap();
        assert_eq!(prompt.windows(13).any(|ids| ids == window), in_rendering);
        let closed = t.decode(&prompt).unwrap();
        let (head, tail) = closed.split_once(&message).unwrap();
        let mut parts = vec![Span {
            source: sources[0],
            range: 0..0,
            join: "",
        }];
        parts.extend(ranges.into_iter().enumerate().map(|(i, range)| Span {
            source: sources[0],
            range,
            join: if i == 0 { head } else { "" },
        }));
        parts.push(Span {
            source: sources[0],
            range: 0..0,
            join: tail,
        });
        let problem = coverage_guard(17, &original, &sources, prompt, vec![56]);
        let recipe = guard_recipe(
            &problem,
            &variants,
            &parts,
            Render::DescribedExtract {
                dialogue: &json,
                form: ChatForm::Whole,
                close_thinking: true,
            },
            &[Span {
                source: sources[0],
                range: passage.len() + 1..original.len(),
                join: "",
            }],
        );
        let pins = [supplied_suite(&problem, &variants, &recipe)];
        check_original_probes(
            &tools,
            &objects,
            &pins,
            &[
                (&sample, &[], Some(FamilyBlock::FamilyOverlap)),
                (
                    "Separate training archive.",
                    window,
                    Some(FamilyBlock::FamilyOverlap),
                ),
                (&control, &[], Some(FamilyBlock::FamilyOverlap)),
                (&original, &[], Some(FamilyBlock::ExactCopyCheck)),
            ],
        );
    }
}

#[test]
fn shared_template_and_exempt_answer_leave_unrelated_chats_separate() {
    use prefixes::{ChatForm, Render, Span};

    let tools = coverage_tools();
    let t = &tools.tokenizer;
    let answer = t
        .encode(r#"{"items":[],"next_cursor":null,"error":null,"warnings":[],"complete":true}"#)
        .unwrap();
    assert!(answer.len() >= 13);
    let stopped = t
        .decode(&[answer.as_slice(), &[nacre_text::END_OF_TEXT]].concat())
        .unwrap();
    let chat = [
        (
            "Eclipse",
            "Report all lunar eclipses visible in Paris today.",
        ),
        ("Harbor", "List available berths at the marina before dawn."),
    ]
    .map(|(tool, question)| {
        serde_json::json!({
            "tools":[{"name":tool,"defer_loading":true}],
            "messages":[{"role":"user","content":question}],
            "add_generation_prompt":true,
        })
        .to_string()
    });
    let rendered = chat
        .each_ref()
        .map(|json| t.render_chat_json(json.as_bytes()).unwrap());
    let prompts = rendered
        .each_ref()
        .map(|text| t.guard_prompt(&t.encode(text).unwrap()).unwrap());
    let closed = prompts.each_ref().map(|ids| t.decode(ids).unwrap());
    for json_source in [false, true] {
        let mut objects = Preimages::new();
        let inputs = if json_source { &chat } else { &closed };
        let originals = inputs.each_ref().map(|prompt| format!("{prompt}{stopped}"));
        let sources = originals
            .each_ref()
            .map(|raw| [verbatim(&mut objects, raw.as_bytes())]);
        let variants = [0, 1].map(|i| {
            [prefixes::Variant {
                id: id(i as u32 + 1),
                sources: &sources[i],
            }]
        });
        let problems = [0, 1].map(|i| {
            coverage_guard(
                17,
                &originals[i],
                &sources[i],
                prompts[i].clone(),
                answer.clone(),
            )
        });
        let recipes = [0, 1].map(|i| {
            let render = if json_source {
                Render::Dialogue {
                    bytes: rendered[i].len(),
                    form: ChatForm::Whole,
                    close_thinking: true,
                }
            } else {
                Render::DescribedExtract {
                    dialogue: &chat[i],
                    form: ChatForm::Whole,
                    close_thinking: true,
                }
            };
            guard_recipe_with_role(
                &problems[i],
                &variants[i],
                &[Span {
                    source: sources[i][0],
                    range: 0..inputs[i].len(),
                    join: "",
                }],
                render,
                &[Span {
                    source: sources[i][0],
                    range: inputs[i].len()..originals[i].len(),
                    join: "",
                }],
                Render::GenericSyntax {
                    reason: "Fixed JSON envelope for an empty result.",
                },
            )
        });
        let pins = [0, 1].map(|i| supplied_suite(&problems[i], &variants[i], &recipes[i]));
        let rows = [0, 1].map(|i| CatalogRecord {
            candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
            ..typed(Proposed, i as u32 + 1, &sources[i])
        });
        let origins = [evidence(Proposed, id(1)), evidence(Proposed, id(2))];
        let mut data = input(&objects, &rows, vec![], &[], &origins);
        data.catalog.suites = &pins;
        let mut review = tools.run(data, BUDGET).unwrap();
        assert!(transcript(&mut review).is_empty());
        assert_eq!(
            review
                .catalog()
                .problems(pins.to_vec(), LIMITS)
                .unwrap()
                .len(),
            2
        );
    }
}

#[test]
fn source_span_capacity_is_admitted_by_suite_walk() {
    use prefixes::{Render, ReviewRows, Span, SuiteComparisons};

    let tools = coverage_tools();
    let t = &tools.tokenizer;
    let suffix = t.decode(&nacre_text::GUARD_SUFFIX).unwrap();
    let stop = t.decode(&[nacre_text::END_OF_TEXT]).unwrap();
    for count in [4096, 4097, 4098] {
        let spaces = count - 2;
        let text = format!("Return OK after {spaces} spaces.{suffix}");
        let answer = format!("{}OK", " ".repeat(spaces));
        let original = format!("{text} OK{stop}");
        let mut objects = Preimages::new();
        let sources = [verbatim(&mut objects, original.as_bytes())];
        let variants = [prefixes::Variant {
            id: id(1),
            sources: &sources,
        }];
        let problem = coverage_guard(
            21,
            &original,
            &sources,
            t.encode(&text).unwrap(),
            t.encode(&answer).unwrap(),
        );
        prefixes::stage_one(t, &problem).unwrap();
        let mut parts = vec![
            Span {
                source: sources[0],
                range: text.len()..text.len() + 1,
                join: ""
            };
            spaces
        ];
        parts.push(Span {
            source: sources[0],
            range: text.len() + 1..original.len(),
            join: "",
        });
        let recipe = guard_recipe(
            &problem,
            &variants,
            &[Span {
                source: sources[0],
                range: 0..text.len(),
                join: "",
            }],
            Render::Extract,
            &parts,
        );
        let pin = supplied_suite(&problem, &variants, &recipe);
        let run = |cap| {
            let mut limits = CatalogLimits {
                retained_bytes: cap,
                ..LIMITS
            };
            let mut comparisons = SuiteComparisons::default();
            build::suite_entries(
                t,
                &objects,
                &pin,
                &mut limits,
                &mut comparisons,
                ReviewRows {
                    pin: id(1),
                    exemptions: &mut Vec::new(),
                    declarations: None,
                },
            )?;
            assert!(
                comparisons
                    .streams
                    .iter()
                    .any(|entry| entry.rendered == answer)
            );
            assert_eq!(comparisons.spans.len(), count);
            let live = comparisons.spans.capacity() * std::mem::size_of::<prefixes::SourceSpan>();
            let streams =
                comparisons.streams.capacity() * std::mem::size_of::<prefixes::Comparison>();
            let demand = cap - limits.retained_bytes;
            assert!(demand >= live + streams);
            Ok((demand, comparisons.spans.capacity()))
        };
        let measured = run(usize::MAX).unwrap();
        incomplete(run(measured.0 - 1), "catalog retained bytes");
        assert_eq!(run(measured.0).unwrap(), measured);
        assert_eq!(run(measured.0 + 1).unwrap(), measured);
        println!("{count} spans: demand/capacity {measured:?}, refusal/pass/pass");
    }
}

#[test]
fn straddling_tokens_do_not_match_as_complete_fields() {
    use prefixes::{ChatForm, Render, Span};

    let dir = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tools = Tools {
        tokenizer: Tokenizer::load(&dir).unwrap(),
        importer: Importer::load(&dir).unwrap(),
        scratch: Scratch::new(),
    };
    let t = &tools.tokenizer;
    let mut objects = Preimages::new();
    let mut committed = None;
    for (parts, field, category_copy) in [
        (["Select the c", "at", "egory for this item."], "at", false),
        (
            ["Select the ", "category", " for this item."],
            "category",
            true,
        ),
    ] {
        let json = serde_json::json!({"messages":[{"role":"user","content":parts}],
            "add_generation_prompt":true})
        .to_string();
        let (_, ids) = t.render_and_encode_chat_json(json.as_bytes()).unwrap();
        let ids = t.guard_prompt(&ids).unwrap();
        assert_eq!(ids, *committed.get_or_insert_with(|| ids.clone()));
        let prompt = t.decode(&ids).unwrap();
        let answer = t.decode(&[34, nacre_text::END_OF_TEXT]).unwrap();
        let original = format!("{prompt}{answer}");
        let sources = [verbatim(&mut objects, original.as_bytes())];
        let variants = [prefixes::Variant {
            id: id(1),
            sources: &sources,
        }];
        let (problem, _) = behavior_suite(
            original_blob_id(original.as_bytes()),
            sources[0],
            ids,
            0..prompt.len(),
            prompt.len()..original.len(),
            &variants,
        );
        let recipe = guard_recipe(
            &problem,
            &variants,
            &[Span {
                source: sources[0],
                range: 0..prompt.len(),
                join: "",
            }],
            Render::DescribedExtract {
                dialogue: &json,
                form: ChatForm::Whole,
                close_thinking: true,
            },
            &[Span {
                source: sources[0],
                range: prompt.len()..original.len(),
                join: "",
            }],
        );
        let rows = [CatalogRecord {
            candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
            ..typed(Proposed, 1, &sources)
        }];
        let pins = [supplied_suite(&problem, &variants, &recipe)];
        let origins = [evidence(Proposed, id(1)), evidence(Training, id(2))];
        let run = |text: &str, with_ids| {
            let ids = t.encode(text).unwrap();
            let tokens = [ids.as_slice()];
            let mut training = external(
                Training,
                id(2),
                if with_ids {
                    b"Independent original"
                } else {
                    text.as_bytes()
                },
            );
            if with_ids {
                training.source_tokens = &tokens;
            }
            let mut data = input(&objects, &rows, vec![training], &[], &origins);
            data.catalog.suites = &pins;
            tools.run(data, BUDGET).map(|_| ())
        };
        for with_ids in [false, true] {
            for text in [field, "Select the category for this item."] {
                blocked(run(text, with_ids), FamilyBlock::ExactCopyCheck);
            }
            let spaced = run(" category", with_ids);
            if category_copy && !with_ids {
                blocked(spaced, FamilyBlock::ExactCopyCheck);
            } else {
                spaced.unwrap();
            }
            if category_copy {
                blocked(run("category", with_ids), FamilyBlock::ExactCopyCheck);
            } else {
                run("category", with_ids).unwrap();
            }
        }
    }
}

#[test]
fn plain_guard_prompt_uses_whole_text_shingle_threshold() {
    let path = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tools = Tools {
        tokenizer: Tokenizer::load(&path).unwrap(),
        importer: Importer::load(&path).unwrap(),
        scratch: Scratch::new(),
    };
    for pre_wrapper in [
        [
            154821, 154838, 154832, 154825, 154835, 154839, 154821, 154840, 154851, 154852, 154823,
            154830, 154821, 154836, 154833, 154852, 154832, 154851, 154834, 154831, 154835, 154853,
        ],
        [
            154821, 154828, 154832, 154825, 154835, 154829, 154821, 154827, 154824, 154822, 154823,
            154830, 154821, 154836, 154833, 154822, 154832, 154824, 154834, 154831, 154835, 154826,
        ],
    ] {
        check_guard_prompt_shingle_threshold(&tools, pre_wrapper);
    }
}

fn check_guard_prompt_shingle_threshold(tools: &Tools, pre_wrapper: [u32; 22]) {
    let ids = [pre_wrapper.as_slice(), &nacre_text::GUARD_SUFFIX].concat();
    let prompt = tools.tokenizer.decode(&ids).unwrap();
    assert_eq!(tools.tokenizer.encode(&prompt).unwrap(), ids);
    let answer = tools
        .tokenizer
        .decode(&[34, nacre_text::END_OF_TEXT])
        .unwrap();
    let raw = format!("{prompt}{answer}{}", " stone arch".repeat(90));
    let mut objects = Preimages::new();
    let sources = [verbatim(&mut objects, raw.as_bytes())];
    let catalog = [CatalogRecord {
        candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
        ..typed(Proposed, 1, &sources)
    }];
    let variants = [prefixes::Variant {
        id: id(1),
        sources: &sources,
    }];
    let (problem, recipe) = behavior_suite(
        original_blob_id(raw.as_bytes()),
        sources[0],
        ids.clone(),
        0..prompt.len(),
        prompt.len()..prompt.len() + answer.len(),
        &variants,
    );
    let pins = [supplied_suite(&problem, &variants, &recipe)];
    let origins = [evidence(Proposed, id(1)), evidence(Training, id(2))];
    let archive_ids = tools.tokenizer.encode(&raw).unwrap();
    for intersection in [11, 12, 13] {
        let other: Vec<_> = ids[..12 + intersection]
            .iter()
            .copied()
            .chain(30000..30020 - intersection as u32)
            .collect();
        assert_eq!(
            intersections(&ids, &other),
            (intersection as u128, 33 - intersection as u128, 13),
        );
        assert!(oracle(&[(id(1), &archive_ids), (id(2), &other)]).is_empty());
        let other_streams = [other.as_slice()];
        let training = || FamilyRecord {
            source_tokens: &other_streams,
            ..external(
                Training,
                id(2),
                b"training source with standalone comparison IDs",
            )
        };
        let mut data = input(&objects, &catalog, vec![training()], &[], &origins);
        data.catalog.suites = &pins;
        let result = tools.run(data, BUDGET);
        if intersection < 12 {
            assert_eq!(
                result
                    .unwrap()
                    .catalog()
                    .problems(pins.to_vec(), LIMITS)
                    .unwrap(),
                std::slice::from_ref(&problem)
            );
            println!("whole prompt shingle intersection {intersection}: accepted");
        } else {
            blocked(result, FamilyBlock::FamilyOverlap);
            println!("whole prompt shingle intersection {intersection}: FamilyOverlap");
        }
        let history = [typed(Retired, 1, &sources)];
        let origins = [evidence(Retired, id(1)), evidence(Training, id(2))];
        let mut data = input(&objects, &history, vec![training()], &[], &origins);
        data.catalog.suites = &pins;
        let result = tools.run(data, BUDGET);
        if intersection < 12 {
            assert!(
                result
                    .unwrap()
                    .catalog()
                    .problems(pins.to_vec(), LIMITS)
                    .unwrap()
                    .is_empty()
            );
        } else {
            blocked(result, FamilyBlock::FamilyOverlap);
        }
    }
}

#[test]
fn rendered_behavior_dialogue_checks_rendered_bytes_and_extracted_ids() {
    let path = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tools = Tools {
        tokenizer: Tokenizer::load(&path).unwrap(),
        importer: Importer::load(&path).unwrap(),
        scratch: Scratch::new(),
    };
    let chat = r#"{"messages":[{"role":"user","content":"An archived coral notebook."}],"add_generation_prompt":true}"#;
    let (rendered, ids) = tools
        .tokenizer
        .render_and_encode_chat_json(chat.as_bytes())
        .unwrap();
    let guard_ids = tools.tokenizer.guard_prompt(&ids).unwrap();
    let answer = tools
        .tokenizer
        .decode(&[34, nacre_text::END_OF_TEXT])
        .unwrap();
    let raw = format!("{chat}{answer}");
    let mut objects = Preimages::new();
    let sources = [verbatim(&mut objects, raw.as_bytes())];
    let rows = [CatalogRecord {
        candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
        ..typed(Proposed, 1, &sources)
    }];
    let variants = [prefixes::Variant {
        id: id(1),
        sources: &sources,
    }];
    let (problem, _) = behavior_suite(
        original_blob_id(raw.as_bytes()),
        sources[0],
        guard_ids.clone(),
        0..chat.len(),
        chat.len()..raw.len(),
        &variants,
    );
    let recipe = guard_recipe_with_role(
        &problem,
        &variants,
        &[prefixes::Span {
            source: sources[0],
            range: 0..chat.len(),
            join: "",
        }],
        prefixes::Render::Dialogue {
            form: prefixes::ChatForm::Whole,
            bytes: rendered.len(),
            close_thinking: true,
        },
        &[prefixes::Span {
            source: sources[0],
            range: chat.len()..raw.len(),
            join: "",
        }],
        prefixes::Render::GenericSyntax {
            reason: "Fixed choice label in this fixture.",
        },
    );
    let pins = [supplied_suite(&problem, &variants, &recipe)];
    let closed = format!("{rendered}</think>");
    assert_eq!(tools.tokenizer.encode(&closed).unwrap(), guard_ids);
    let pre_wrapper = tools.tokenizer.encode(chat).unwrap();
    assert_ne!(tools.tokenizer.encode(&raw).unwrap(), pre_wrapper);
    assert_eq!((guard_ids.len(), pre_wrapper.len()), (18, 22));
    let unlimited = prefixes::Budget {
        visits: usize::MAX,
        bytes: usize::MAX,
        ids: usize::MAX,
        retained: usize::MAX,
    };
    let compare = |mut budget| {
        let mut comparisons = Vec::new();
        let result = prefixes::compare(
            &tools.tokenizer,
            &objects,
            &pins[0].wire,
            pins[0].review,
            &mut budget,
            &mut comparisons,
        );
        (result, budget, comparisons)
    };
    let (result, measured, comparisons) = compare(unlimited);
    result.unwrap();
    let raw = comparisons
        .iter()
        .position(|entry| entry.kind == prefixes::ComparisonKind::RawDialogue)
        .unwrap();
    assert_eq!(comparisons[raw].rendered_ids, pre_wrapper);
    let fields = &comparisons[..raw];
    let saved_ids = fields
        .iter()
        .map(|entry| entry.rendered_ids.len())
        .sum::<usize>();
    let encoded_ids = fields
        .iter()
        .filter(|entry| {
            entry
                .extent
                .as_ref()
                .is_some_and(|extent| extent.tokens == prefixes::ExtentTokens::Independent)
        })
        .map(|entry| entry.rendered_ids.len())
        .sum::<usize>();
    let initial_ids = 2 * guard_ids.len() + saved_ids + encoded_ids;
    let raw_return = initial_ids + pre_wrapper.len();
    for (allowance, expected_left) in [
        (raw_return - 1, pre_wrapper.len() - 1),
        (raw_return, 0),
        (raw_return + 1, 1),
    ] {
        let (result, remaining, comparisons) = compare(prefixes::Budget {
            ids: allowance,
            ..unlimited
        });
        assert!(matches!(
            result,
            Err(prefixes::Failure {
                site: Some(prefixes::Site::GuardPrompt(0)),
                cause: Error::Limit("suite IDs"),
            })
        ));
        assert_eq!(remaining.ids, expected_left);
        assert_eq!(comparisons.len(), raw);
        println!(
            "Dialogue raw ID allowance {allowance}: {} left, {} typed fields",
            remaining.ids,
            comparisons.len()
        );
    }
    type Meter = fn(&mut prefixes::Budget) -> &mut usize;
    let meters: [(&str, Meter); 4] = [
        ("suite visits", |b| &mut b.visits),
        ("suite bytes", |b| &mut b.bytes),
        ("suite IDs", |b| &mut b.ids),
        ("suite retained bytes", |b| &mut b.retained),
    ];
    for (resource, meter) in meters {
        let needed = usize::MAX - *meter(&mut { measured });
        for allowance in [needed - 1, needed, needed + 1] {
            let mut budget = unlimited;
            *meter(&mut budget) = allowance;
            let (outcome, _, streams) = compare(budget);
            if allowance < needed {
                assert!(
                    matches!(outcome, Err(prefixes::Failure { cause: Error::Limit(name), .. }) if name == resource)
                );
            } else {
                outcome.unwrap();
                assert_eq!(streams.len(), comparisons.len());
            }
        }
        println!("Dialogue {resource} {needed}: refusal, pass, pass");
    }
    let streams = [pre_wrapper.as_slice()];
    let origins = [evidence(Proposed, id(1)), evidence(Training, id(2))];
    let unrelated = b"separate archive";
    for training in [
        external(Training, id(2), unrelated),
        external(Training, id(2), closed.as_bytes()),
        FamilyRecord {
            source_tokens: &streams,
            ..external(Training, id(2), unrelated)
        },
    ] {
        let is_copy = training.entry.original == Some(closed.as_bytes())
            || !training.source_tokens.is_empty();
        let mut data = input(&objects, &rows, vec![training], &[], &origins);
        data.catalog.suites = &pins;
        if is_copy {
            blocked(tools.run(data, BUDGET), FamilyBlock::ExactCopyCheck);
        } else {
            let reviewed = tools.run(data, BUDGET).unwrap();
            assert_eq!(
                reviewed.catalog().problems(pins.to_vec(), LIMITS).unwrap(),
                std::slice::from_ref(&problem)
            );
        }
    }
}

#[test]
fn retired_suite_is_compared_and_kept_out_of_selection() {
    let path = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tools = Tools {
        tokenizer: Tokenizer::load(&path).unwrap(),
        importer: Importer::load(&path).unwrap(),
        scratch: Scratch::new(),
    };
    let suffix = tools.tokenizer.decode(&nacre_text::GUARD_SUFFIX).unwrap();
    let answer = tools
        .tokenizer
        .decode(&[34, nacre_text::END_OF_TEXT])
        .unwrap();
    let prompt = format!("pink chair{suffix}");
    let independent = format!("navy umbrella{suffix}");
    let originals = [
        format!("old full source / {prompt}{answer}"),
        format!("brand new heading / {prompt}{answer}"),
        format!("another archive / {independent}{answer}"),
    ];
    let mut objects = Preimages::new();
    let sources = originals
        .each_ref()
        .map(|one| [verbatim(&mut objects, one.as_bytes())]);
    let variants = std::array::from_fn::<_, 3, _>(|i| {
        [prefixes::Variant {
            id: id(i as u32 + 1),
            sources: &sources[i],
        }]
    });
    let choice_label = prefixes::Render::GenericSyntax {
        reason: "Fixed choice label in this fixture.",
    };
    let suites = std::array::from_fn::<_, 3, _>(|i| {
        let prompt = if i == 2 { &independent } else { &prompt };
        let original = &originals[i];
        let at = original.find(prompt).unwrap();
        behavior_suite_with_role(
            original_blob_id(original.as_bytes()),
            sources[i][0],
            tools.tokenizer.encode(prompt).unwrap(),
            at..at + prompt.len(),
            at + prompt.len()..original.len(),
            &variants[i],
            choice_label,
        )
    });
    let pins = std::array::from_fn::<_, 3, _>(|i| {
        supplied_suite(&suites[i].0, &variants[i], &suites[i].1)
    });
    assert_eq!(suites[0].0.body, suites[1].0.body);
    let row = |role, i: usize| CatalogRecord {
        candidate: (role != Retired).then_some(FamilyCandidate::Behavior { kind: 17 }),
        ..typed(role, i as u32 + 1, &sources[i])
    };
    for role in [Retained, Retired] {
        let rows = [row(role, 0), row(Proposed, 1)];
        let origins = [evidence(role, id(1)), evidence(Proposed, id(2))];
        let review = |suites| {
            let mut data = input(&objects, &rows, vec![], &[], &origins);
            data.catalog.suites = suites;
            tools.run(data, BUDGET)
        };
        blocked(review(&pins[..2]), FamilyBlock::ExactCopyCheck);
        invalid(
            review(&pins[1..2]),
            if role == Retired {
                "missing reviewed retired suite pin"
            } else {
                "missing reviewed suite pin"
            },
        );
    }

    let rows = [row(Retired, 0), row(Proposed, 2)];
    let origins = [evidence(Retired, id(1)), evidence(Proposed, id(3))];
    let data = |suites| {
        let mut data = input(&objects, &rows, vec![], &[], &origins);
        data.catalog.suites = suites;
        data
    };
    let clean = [pins[0].clone(), pins[2].clone()];
    let reviewed = tools.run(data(&clean), BUDGET).unwrap();
    for (rows, passes) in [(5, false), (6, true), (7, true)] {
        let mut budget = BUDGET;
        budget.catalog.preparation.rows = rows;
        let outcome = tools.run(data(&clean), budget);
        if passes {
            assert_eq!(
                outcome.unwrap().catalog().families(),
                reviewed.catalog().families()
            );
        } else {
            incomplete(outcome, "catalog raw rows");
        }
    }
    assert!(reviewed.catalog().families().iter().any(|family| {
        family.members == [id(1)] && family.representative.is_none() && !family.fresh
    }));
    for selected in [clean.to_vec(), clean[1..].to_vec()] {
        assert_eq!(
            reviewed.catalog().problems(selected, LIMITS).unwrap(),
            std::slice::from_ref(&suites[2].0)
        );
    }

    let mut changed_recipe = suites[0].1.clone();
    changed_recipe.push(0);
    let changed = [
        supplied_suite(&suites[0].0, &variants[0], &changed_recipe),
        pins[2].clone(),
    ];
    let frozen = inventory_manifest(&data(&clean), &mut { BUDGET.reconciliation }).unwrap();
    let authority = Rehearsal::approve(&frozen);
    invalid(
        review_inventory(
            data(&changed),
            authority.approval(&frozen),
            &tools.tokenizer,
            BUDGET,
            &tools.scratch.0,
        ),
        "inventory suite pins differ",
    );
    assert!(matches!(
        tools.run(data(&changed), BUDGET),
        Err(ReviewError::InvalidSuite(prefixes::Failure {
            cause: Error::Invalid("suite excess coverage"),
            ..
        }))
    ));
    invalid(
        reviewed.catalog().problems(changed.to_vec(), LIMITS),
        "catalog retired suite pin differs",
    );

    let rows = [row(Retired, 0), row(Retained, 2)];
    let origins = [evidence(Retired, id(1)), evidence(Retained, id(3))];
    let links = [link(1, 3, Revision)];
    let family = suites[0].0.family.min(suites[2].0.family);
    let shared = [variants[0][0], variants[2][0]];
    let derive = |i: usize, prompt: &str, variants: &[prefixes::Variant<'_>]| {
        let at = originals[i].find(prompt).unwrap();
        behavior_suite_with_role(
            family,
            sources[i][0],
            tools.tokenizer.encode(prompt).unwrap(),
            at..at + prompt.len(),
            at + prompt.len()..originals[i].len(),
            variants,
            choice_label,
        )
    };
    let (archived, archived_recipe) = derive(0, &prompt, &shared);
    let (current, current_recipe) = derive(2, &independent, &variants[2]);
    let mut pins = [
        supplied_suite(&archived, &shared, &archived_recipe),
        supplied_suite(&current, &variants[2], &current_recipe),
    ];
    for _ in 0..2 {
        let mut data = input(&objects, &rows, vec![], &links, &origins);
        data.catalog.suites = &pins;
        let outcome = tools.run(data, BUDGET).unwrap();
        assert_eq!(
            outcome.catalog().problems(pins.to_vec(), LIMITS).unwrap(),
            std::slice::from_ref(&current)
        );
        pins.swap(0, 1);
    }
}

#[test]
fn standalone_guard_answers_cover_short_bodies_and_both_stops() {
    let path = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tools = Tools {
        tokenizer: Tokenizer::load(&path).unwrap(),
        importer: Importer::load(&path).unwrap(),
        scratch: Scratch::new(),
    };
    let tokenizer = &tools.tokenizer;
    let suffix = tokenizer.decode(&nacre_text::GUARD_SUFFIX).unwrap();
    let prompt = format!("select the entry by its code{suffix}");
    let body = tokenizer
        .encode("Maple Grove, 17. Orange cat, 82. Blue box, 93. Red scarf, 12.")
        .unwrap();
    assert_eq!(body.len(), 25);
    for count in [1, 12, 13, 14, 22, 25] {
        let body = &body[..count];
        let stop = nacre_text::END_OF_TEXT;
        let ids = [body, &[stop]].concat();
        let answer = tokenizer.decode(body).unwrap();
        let stopped = tokenizer.decode(&ids).unwrap();
        let mut raw = prompt.clone();
        let ranges: Vec<_> = stopped
            .as_bytes()
            .chunks(6)
            .map(|part| {
                raw.push_str(" ----- | unrelated section | ----- ");
                let start = raw.len();
                raw.push_str(std::str::from_utf8(part).unwrap());
                start..raw.len()
            })
            .collect();
        assert_eq!(intersections(body, &tokenizer.encode(&raw).unwrap()).0, 0);
        let mut objects = Preimages::new();
        let sources = [verbatim(&mut objects, raw.as_bytes())];
        let variants = [prefixes::Variant {
            id: id(1),
            sources: &sources,
        }];
        let problem = Problem {
            family: original_blob_id(raw.as_bytes()),
            sources: SortedSet::new(sources.to_vec()).unwrap(),
            kind: 17,
            body: Body::Guard(Guard {
                prompt: List::new(tokenizer.encode(&prompt).unwrap()).unwrap(),
                minimum: 1,
                check: Check::Exact(
                    SortedSet::new(vec![List::new(body.to_vec()).unwrap()]).unwrap(),
                ),
            }),
        };
        let parts: Vec<_> = ranges
            .into_iter()
            .map(|range| prefixes::Span {
                source: sources[0],
                range,
                join: "",
            })
            .collect();
        let prompt_span = [prefixes::Span {
            source: sources[0],
            range: 0..prompt.len(),
            join: "",
        }];
        let recipe = |role| {
            guard_recipe_with_role(
                &problem,
                &variants,
                &prompt_span,
                prefixes::Render::Extract,
                &parts,
                role,
            )
        };
        let substantive = recipe(prefixes::Render::Extract);
        let generic = recipe(prefixes::Render::GenericSyntax {
            reason: "Inert grammar-label fixture.",
        });
        let pins = [supplied_suite(&problem, &variants, &substantive)];
        if count == 25 {
            let compare = |budget: &mut prefixes::Budget| {
                let mut streams = Vec::new();
                prefixes::compare(
                    tokenizer,
                    &objects,
                    &pins[0].wire,
                    pins[0].review,
                    budget,
                    &mut streams,
                )
                .map(|_| {
                    streams
                        .iter()
                        .filter(|entry| entry.form != prefixes::ComparisonForm::ContextOnly)
                        .count()
                })
            };
            let unlimited = prefixes::Budget {
                visits: usize::MAX,
                bytes: usize::MAX,
                ids: usize::MAX,
                retained: usize::MAX,
            };
            let mut used = unlimited;
            assert_eq!(compare(&mut used).unwrap(), 7);
            type Meter = fn(&mut prefixes::Budget) -> &mut usize;
            let meters: [(&str, Meter); 4] = [
                ("suite visits", |budget| &mut budget.visits),
                ("suite bytes", |budget| &mut budget.bytes),
                ("suite IDs", |budget| &mut budget.ids),
                ("suite retained bytes", |budget| &mut budget.retained),
            ];
            for (name, meter) in meters {
                let limit = usize::MAX - *meter(&mut used);
                for allowance in [limit - 1, limit, limit + 1] {
                    let mut budget = unlimited;
                    *meter(&mut budget) = allowance;
                    let result = compare(&mut budget);
                    if allowance < limit {
                        assert!(matches!(
                            result,
                            Err(prefixes::Failure { cause: Error::Limit(at), .. }) if at == name
                        ));
                    } else {
                        assert_eq!(result.unwrap(), 7);
                    }
                }
                println!(
                    "complete answer {name}: {} refused, {limit} and {} passed",
                    limit - 1,
                    limit + 1
                );
            }
        }
        let catalog = [CatalogRecord {
            candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
            ..typed(Proposed, 1, &sources)
        }];
        let origins = [evidence(Proposed, id(1)), evidence(Training, id(2))];
        let full = format!("{prompt}{stopped}");
        let bytes_only = format!("\r\n{answer}\t");
        let stopped_bytes_only = format!("\r\n{stopped}\t");
        assert_ne!(tokenizer.encode(&bytes_only).unwrap(), body);
        assert_ne!(tokenizer.encode(&stopped_bytes_only).unwrap(), ids);
        let alt_ids = [body, &[nacre_text::USER]].concat();
        let alt_bytes = format!("\r\n{}\t", tokenizer.decode(&alt_ids).unwrap());
        for (syntax, recipe) in [(false, &substantive), (true, &generic)] {
            let pins = [supplied_suite(&problem, &variants, recipe)];
            for (text, tokens, copy) in [
                ("separate text", &[][..], false),
                (prompt.as_str(), &[][..], true),
                (full.as_str(), &[][..], true),
                (bytes_only.as_str(), &[][..], !syntax),
                (stopped_bytes_only.as_str(), &[][..], !syntax),
                (alt_bytes.as_str(), &[][..], !syntax),
                ("separate text", body, !syntax),
                ("separate text", ids.as_slice(), !syntax),
                ("separate text", alt_ids.as_slice(), !syntax),
            ] {
                let streams = [tokens];
                let mut training = external(Training, id(2), text.as_bytes());
                if !tokens.is_empty() {
                    training.source_tokens = &streams;
                }
                let mut data = input(&objects, &catalog, vec![training], &[], &origins);
                data.catalog.suites = &pins;
                let result = tools.run(data, BUDGET);
                if copy {
                    blocked(result, FamilyBlock::ExactCopyCheck);
                } else {
                    assert_eq!(
                        result
                            .unwrap()
                            .catalog()
                            .problems(pins.to_vec(), LIMITS)
                            .unwrap(),
                        std::slice::from_ref(&problem)
                    );
                }
            }
        }
        let clean = |pins| {
            let mut data = input(&objects, &catalog, vec![], &[], &origins[..1]);
            data.catalog.suites = pins;
            data
        };
        let approved = [supplied_suite(&problem, &variants, &generic)];
        let frozen = inventory_manifest(&clean(&approved), &mut { BUDGET.reconciliation }).unwrap();
        let approval = Rehearsal::approve(&frozen);
        let changed = recipe(prefixes::Render::GenericSyntax {
            reason: "Different reviewer rationale.",
        });
        let changed = [supplied_suite(&problem, &variants, &changed)];
        invalid(
            review_inventory(
                clean(&changed),
                approval.approval(&frozen),
                tokenizer,
                BUDGET,
                &tools.scratch.0,
            ),
            "inventory suite pins differ",
        );
        let empty = recipe(prefixes::Render::GenericSyntax { reason: " " });
        let empty = [supplied_suite(&problem, &variants, &empty)];
        assert!(matches!(
            tools.run(clean(&empty), BUDGET),
            Err(ReviewError::InvalidSuite(prefixes::Failure {
                cause: Error::Invalid("suite generic syntax reason"),
                ..
            }))
        ));
        println!(
            "{count} answer IDs: all six standalone byte/ID copies block with no role and pass with generic syntax"
        );

        if count == 22 {
            for (shared, expected_block) in [(8, false), (9, true), (10, true)] {
                let longer: Vec<_> = body[..shared + 12]
                    .iter()
                    .copied()
                    .chain(30000..30020 - shared as u32)
                    .collect();
                let ratio = intersections(&longer, body);
                assert_eq!(ratio, (shared as u128, 30 - shared as u128, 10));
                assert!(
                    oracle(&[(id(1), &tokenizer.encode(&raw).unwrap()), (id(2), &longer)])
                        .is_empty()
                );
                let streams = [longer.as_slice()];
                let training = FamilyRecord {
                    source_tokens: &streams,
                    ..external(Training, id(2), b"separate archive")
                };
                let mut data = input(&objects, &catalog, vec![training], &[], &origins);
                data.catalog.suites = &pins;
                let result = tools.run(data, BUDGET);
                if expected_block {
                    blocked(result, FamilyBlock::FamilyOverlap);
                } else {
                    assert!(result.is_ok());
                }
                println!(
                    "answer shingles intersection/union/min {ratio:?}, blocked {expected_block}"
                );
            }
        }
    }
}

#[test]
fn complete_tool_call_is_compared_without_prompt() {
    use nacre_exam::{Action, Call, Cell, Reference, State, ToolTask, Transition, TurnNode};
    let path = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tools = Tools {
        tokenizer: Tokenizer::load(&path).unwrap(),
        importer: Importer::load(&path).unwrap(),
        scratch: Scratch::new(),
    };
    let t = &tools.tokenizer;
    let suffix = t.decode(&nacre_text::GUARD_SUFFIX).unwrap();
    let prompt = format!("choose a station for the sample batch{suffix}");
    let name = "Dispatch_Meadow_Station_783";
    let mut ids = vec![nacre_text::CALL_OPEN];
    ids.extend(name.bytes().map(|b| u32::from(b - 33)));
    ids.extend([nacre_text::CALL_CLOSE, nacre_text::OBSERVATION]);
    let stopped = t.decode(&ids).unwrap();
    let unstopped = t.decode(&ids[..ids.len() - 1]).unwrap();
    assert!(stopped.contains(name));
    let mut raw = prompt.clone();
    let ranges: Vec<_> = stopped
        .as_bytes()
        .chunks(4)
        .map(|v| {
            raw.push_str(" far apart ");
            let start = raw.len();
            raw.push_str(std::str::from_utf8(v).unwrap());
            start..raw.len()
        })
        .collect();
    let mut objects = Preimages::new();
    let src = [verbatim(&mut objects, raw.as_bytes())];
    let vars = [prefixes::Variant {
        id: id(1),
        sources: &src,
    }];
    let edge = Transition {
        call: Call {
            name: BoundedString::new(name.to_owned()).unwrap(),
            args: List::new(vec![]).unwrap(),
        },
        action: Action {
            require: List::new(vec![Cell { index: 0, value: 0 }]).unwrap(),
            assign: List::new(vec![Cell { index: 0, value: 1 }]).unwrap(),
            forbidden: false,
        },
        next: 255,
        reply: List::new(vec![]).unwrap(),
        reference: Reference {
            output: List::new(ids.clone()).unwrap(),
        },
    };
    let guard = Guard {
        minimum: 1,
        prompt: List::new(t.encode(&prompt).unwrap()).unwrap(),
        check: Check::Tool(ToolTask {
            state: State {
                initial: List::new(vec![0]).unwrap(),
                goal: List::new(vec![1]).unwrap(),
                protected: 0,
            },
            turns: List::new(vec![TurnNode {
                edges: List::new(vec![edge]).unwrap(),
            }])
            .unwrap(),
        }),
    };
    let p = Problem {
        family: original_blob_id(raw.as_bytes()),
        sources: SortedSet::new(src.to_vec()).unwrap(),
        kind: 19,
        body: Body::Guard(guard),
    };
    prefixes::stage_one(t, &p).unwrap();
    let mut r = vec![];
    prefixes::RECIPE_VERSION.encode(&mut r);
    ObjectKey::from_wire(ObjectKind::Problem, &p.encode_to_vec())
        .id
        .encode(&mut r);
    VarU64(1).encode(&mut r);
    vars[0].encode(&mut r);
    for (site, spans) in [
        (
            prefixes::Site::GuardPrompt(0),
            std::iter::once(0..prompt.len()).collect(),
        ),
        (prefixes::Site::Call(0, 0), ranges),
    ] {
        let parts: Vec<_> = spans
            .into_iter()
            .map(|range| prefixes::Span {
                source: src[0],
                range,
                join: "",
            })
            .collect();
        prefixes::Row {
            site,
            parts: &parts,
            render: prefixes::Render::Extract,
            exact_stop: None,
        }
        .encode(&mut r);
    }
    let pins = [supplied_suite(&p, &vars, &r)];
    let rows = [CatalogRecord {
        candidate: Some(FamilyCandidate::Behavior { kind: 19 }),
        ..typed(Proposed, 1, &src)
    }];
    let origins = [evidence(Proposed, id(1)), evidence(Training, id(2))];
    let context = format!("{prompt}{stopped}");
    for (what, text, tokens) in [
        ("control", "unrelated", &[][..]),
        ("context", &context, &[][..]),
        ("body", &unstopped, &[][..]),
        ("output", &stopped, &[][..]),
        ("ids", "unrelated", &ids[..ids.len() - 1]),
        ("full ids", "unrelated", ids.as_slice()),
    ] {
        let set = [tokens];
        let mut row = external(Training, id(2), text.as_bytes());
        if !tokens.is_empty() {
            row.source_tokens = &set;
        }
        let mut x = input(&objects, &rows, vec![row], &[], &origins);
        x.catalog.suites = &pins;
        let result = tools.run(x, BUDGET).and_then(|ok| {
            ok.catalog()
                .problems(pins.to_vec(), LIMITS)
                .map(|p| p.len())
        });
        assert_eq!(ids.len(), 30);
        if what == "control" {
            assert_eq!(result.unwrap(), 1);
        } else {
            blocked(result, FamilyBlock::ExactCopyCheck);
        }
    }
}

#[test]
fn reviewed_predecessor_requires_all_distinct_suite_bindings() {
    let dir = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tools = Tools {
        tokenizer: Tokenizer::load(&dir).unwrap(),
        importer: Importer::load(&dir).unwrap(),
        scratch: Scratch::new(),
    };
    let tokenizer = &tools.tokenizer;
    let suffix = tokenizer.decode(&nacre_text::GUARD_SUFFIX).unwrap();
    let answer = tokenizer.decode(&[34, nacre_text::END_OF_TEXT]).unwrap();
    let old_text = format!("pink chair{suffix}");
    let new_text = format!("grey owl{suffix}");
    let raw = format!("{old_text}{new_text}{answer}");
    let mut objects = Preimages::new();
    let sources = [verbatim(&mut objects, raw.as_bytes())];
    let variants = [prefixes::Variant {
        id: id(1),
        sources: &sources,
    }];
    let derive = |prompt: &str| {
        let start = raw.find(prompt).unwrap();
        behavior_suite(
            original_blob_id(raw.as_bytes()),
            sources[0],
            tokenizer.encode(prompt).unwrap(),
            start..start + prompt.len(),
            old_text.len() + new_text.len()..raw.len(),
            &variants,
        )
    };
    let (old_problem, old_recipe) = derive(&old_text);
    let (new_problem, new_recipe) = derive(&new_text);
    let old = supplied_suite(&old_problem, &variants, &old_recipe);
    let new = supplied_suite(&new_problem, &variants, &new_recipe);
    let behavior = |role| CatalogRecord {
        candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
        ..typed(role, 1, &sources)
    };
    let initial_rows = [behavior(Proposed)];
    let initial_origins = [evidence(Proposed, id(1))];
    let initial = || {
        let mut data = input(&objects, &initial_rows, vec![], &[], &initial_origins);
        data.catalog.suites = std::slice::from_ref(&old);
        data
    };
    let first = Lineage {
        predecessor: Predecessor::First,
        retained_sources: &[],
    };
    let reviewed = tools.run_lineage(initial(), &first, None, BUDGET).unwrap();
    let history = reviewed.history().unwrap();
    let rows = [typed(Retired, 1, &sources), behavior(Retained)];
    let origins = [
        evidence(Retired, id(1)),
        evidence(Retained, id(1)),
        evidence(Training, id(2)),
    ];
    let training = ["independent training", &old_text, &new_text];
    let run = |current, archived, copy: usize, budget| {
        let mut data = input(
            &objects,
            &rows,
            vec![external(Training, id(2), training[copy].as_bytes())],
            &[],
            &origins,
        );
        data.catalog.suites = current;
        let lineage = Lineage {
            predecessor: Predecessor::Reviewed {
                history,
                suites: archived,
            },
            retained_sources: &[],
        };
        tools.run_lineage(data, &lineage, Some(history.revision()), budget)
    };
    for copy in [1, 2] {
        blocked(
            run(
                std::slice::from_ref(&new),
                std::slice::from_ref(&old),
                copy,
                BUDGET,
            ),
            FamilyBlock::ExactCopyCheck,
        );
    }
    for archived in [&[][..], std::slice::from_ref(&new)] {
        invalid(
            run(std::slice::from_ref(&new), archived, 0, BUDGET),
            "inventory predecessor suite bindings differ",
        );
    }
    let archive_duplicates = [old.clone(), old.clone()];
    let next = run(std::slice::from_ref(&new), &archive_duplicates, 0, BUDGET).unwrap();
    assert_eq!(
        next.catalog().problems(vec![new.clone()], LIMITS).unwrap(),
        std::slice::from_ref(&new_problem)
    );
    let next_history = next.history().unwrap();
    let repeated = run(
        std::slice::from_ref(&new),
        std::slice::from_ref(&old),
        0,
        BUDGET,
    )
    .unwrap();
    assert_eq!(
        repeated.history().unwrap().revision(),
        next_history.revision()
    );
    type Meter = fn(&mut InventoryLimits) -> &mut usize;
    let meters: [(&str, Meter); 3] = [
        ("inventory reconciliation rows", |limits| &mut limits.rows),
        ("inventory reconciliation bytes", |limits| {
            &mut limits.content_bytes
        }),
        ("inventory retained bytes", |limits| {
            &mut limits.retained_bytes
        }),
    ];
    for (name, meter) in meters {
        let at = |allowance| {
            let mut budget = BUDGET;
            *meter(&mut budget.reconciliation) = allowance;
            run(std::slice::from_ref(&new), &archive_duplicates, 0, budget)
        };
        let needed = demand(|allowance| at(allowance).is_ok());
        incomplete(at(needed - 1), name);
        for allowance in [needed, needed + 1] {
            assert_eq!(
                at(allowance).unwrap().history().unwrap().revision(),
                next_history.revision()
            );
        }
        println!(
            "suite lineage {name}: {} refused, {needed} and {} passed",
            needed - 1,
            needed + 1
        );
    }

    let retained = [typed(Retained, 1, &sources)];
    let retained_origin = [evidence(Retained, id(1))];
    let former = [RetainedSource {
        member: id(1),
        role: SourceRole::FormerSuite,
    }];
    let source_only = [RetainedSource {
        member: id(1),
        role: SourceRole::SourceOnly,
    }];
    let retained_input = || input(&objects, &retained, vec![], &[], &retained_origin);
    for (role, message) in [
        (&[][..], "missing retained source classification"),
        (&former[..], "missing reviewed former suite pin"),
    ] {
        let lineage = Lineage {
            predecessor: Predecessor::First,
            retained_sources: role,
        };
        invalid(
            tools.run_lineage(retained_input(), &lineage, None, BUDGET),
            message,
        );
    }
    let source = Lineage {
        predecessor: Predecessor::First,
        retained_sources: &source_only,
    };
    assert!(
        tools
            .run_lineage(retained_input(), &source, None, BUDGET)
            .is_ok()
    );
    invalid(
        tools.run_lineage(retained_input(), &source, Some(history.revision()), BUDGET),
        "inventory predecessor revision differs",
    );

    let archived = [new.clone(), old.clone()];
    let third = |suites, role| Lineage {
        predecessor: Predecessor::Reviewed {
            history: next_history,
            suites,
        },
        retained_sources: role,
    };
    invalid(
        tools.run_lineage(
            retained_input(),
            &third(&archived, &source_only),
            Some(next_history.revision()),
            BUDGET,
        ),
        "former suite classified as source only",
    );
    invalid(
        tools.run_lineage(
            retained_input(),
            &third(&archived[..1], &former),
            Some(next_history.revision()),
            BUDGET,
        ),
        "inventory predecessor suite bindings differ",
    );
    let later = tools
        .run_lineage(
            retained_input(),
            &third(&archived, &former),
            Some(next_history.revision()),
            BUDGET,
        )
        .unwrap();
    assert!(later.catalog().problems(vec![], LIMITS).unwrap().is_empty());
}

#[test]
fn source_only_retirement_keeps_originals_and_classification() {
    let dir = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tools = Tools {
        tokenizer: Tokenizer::load(&dir).unwrap(),
        importer: Importer::load(&dir).unwrap(),
        scratch: Scratch::new(),
    };
    let mut objects = Preimages::new();
    let raw = b"Reviewed salt marsh survey";
    let sources = [verbatim(&mut objects, raw)];
    let tokenizer = &tools.tokenizer;
    let suffix = tokenizer.decode(&nacre_text::GUARD_SUFFIX).unwrap();
    let prompt = format!("select the next compass bearing{suffix}");
    let archive = format!(
        "{prompt}{}",
        tokenizer.decode(&[34, nacre_text::END_OF_TEXT]).unwrap()
    );
    let suite_sources = [verbatim(&mut objects, archive.as_bytes())];
    let variants = [prefixes::Variant {
        id: id(3),
        sources: &suite_sources,
    }];
    let (problem, recipe) = behavior_suite(
        original_blob_id(archive.as_bytes()),
        suite_sources[0],
        tokenizer.encode(&prompt).unwrap(),
        0..prompt.len(),
        prompt.len()..archive.len(),
        &variants,
    );
    let suites = [supplied_suite(&problem, &variants, &recipe)];
    let retained = [
        typed(Retained, 1, &sources),
        CatalogRecord {
            candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
            ..typed(Proposed, 3, &suite_sources)
        },
    ];
    let origin = [evidence(Retained, id(1)), evidence(Proposed, id(3))];
    let classification = [RetainedSource {
        member: id(1),
        role: SourceRole::SourceOnly,
    }];
    let first = Lineage {
        predecessor: Predecessor::First,
        retained_sources: &classification,
    };
    let mut initial = input(&objects, &retained, vec![], &[], &origin);
    initial.catalog.suites = &suites;
    let history = tools
        .run_lineage(initial, &first, None, BUDGET)
        .unwrap()
        .into_history()
        .unwrap();
    let retired = [
        typed(Retired, 1, &sources),
        typed(Retired, 3, &suite_sources),
    ];
    let past = [
        evidence(Retired, id(1)),
        evidence(Retired, id(3)),
        evidence(Training, id(2)),
    ];
    let successor = |retained_sources| Lineage {
        predecessor: Predecessor::Reviewed {
            history: &history,
            suites: &suites,
        },
        retained_sources,
    };
    let data = || input(&objects, &retired, vec![], &[], &past[..2]);
    for roles in [&[][..], &classification[..]] {
        let result = tools
            .run_lineage(data(), &successor(roles), Some(history.revision()), BUDGET)
            .unwrap();
        assert!(
            result
                .catalog()
                .problems(vec![], LIMITS)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            result.into_history().unwrap().retained_bytes(),
            history.retained_bytes()
        );
    }
    blocked(
        tools.run_lineage(
            input(
                &objects,
                &retired,
                vec![external(Training, id(2), raw)],
                &[],
                &past,
            ),
            &successor(&[]),
            Some(history.revision()),
            BUDGET,
        ),
        FamilyBlock::ExactCopyCheck,
    );
    let unbound = Lineage {
        predecessor: Predecessor::Reviewed {
            history: &history,
            suites: &[],
        },
        ..successor(&[])
    };
    invalid(
        tools.run_lineage(data(), &unbound, Some(history.revision()), BUDGET),
        "inventory predecessor suite bindings differ",
    );
    let changed = [RetainedSource {
        member: id(1),
        role: SourceRole::FormerSuite,
    }];
    invalid(
        tools.run_lineage(
            data(),
            &successor(&changed),
            Some(history.revision()),
            BUDGET,
        ),
        "inventory source classification changed",
    );
    invalid(
        tools.run_lineage(
            data(),
            &Lineage {
                retained_sources: &[],
                ..first
            },
            None,
            BUDGET,
        ),
        "missing reviewed retired suite pin",
    );
    println!(
        "source-only retirement carried its classification, blocked a copy, and refused reclassification"
    );
}

#[test]
fn owned_history_and_binding_admission() {
    let dir = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tools = Tools {
        tokenizer: Tokenizer::load(&dir).unwrap(),
        importer: Importer::load(&dir).unwrap(),
        scratch: Scratch::new(),
    };
    let tokenizer = &tools.tokenizer;
    let suffix = tokenizer.decode(&nacre_text::GUARD_SUFFIX).unwrap();
    let mut raw = String::new();
    let prompts: Vec<_> = (0..33)
        .map(|i| {
            let start = raw.len();
            raw.push_str(&format!("find tray number {i}{suffix}"));
            start..raw.len()
        })
        .collect();
    let answer = raw.len();
    raw.push_str(&tokenizer.decode(&[34, nacre_text::END_OF_TEXT]).unwrap());
    let mut objects = Preimages::new();
    let sources = [verbatim(&mut objects, raw.as_bytes())];
    let variants = [prefixes::Variant {
        id: id(1),
        sources: &sources,
    }];
    let recipes: Vec<_> = prompts
        .into_iter()
        .map(|range| {
            behavior_suite(
                original_blob_id(raw.as_bytes()),
                sources[0],
                tokenizer.encode(&raw[range.clone()]).unwrap(),
                range,
                answer..raw.len(),
                &variants,
            )
        })
        .collect();
    let suites: Vec<_> = recipes
        .iter()
        .map(|(problem, recipe)| supplied_suite(problem, &variants, recipe))
        .collect();
    let rows = [CatalogRecord {
        candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
        ..typed(Retained, 1, &sources)
    }];
    let origins = [evidence(Retained, id(1))];
    let data = |index| {
        let mut data = input(&objects, &rows, vec![], &[], &origins);
        data.catalog.suites = &suites[index..index + 1];
        data
    };
    let reset_reads = || inventory::BINDING_KEY_READS.with(|count| count.replace(0));
    let mut history = None;
    let mut measurements = Vec::new();
    for index in 0..33 {
        let lineage = Lineage {
            predecessor: history.as_ref().map_or(Predecessor::First, |previous| {
                Predecessor::Reviewed {
                    history: previous,
                    suites: &suites[..index],
                }
            }),
            retained_sources: &[],
        };
        let predecessor = history.as_ref().map(inventory::InventoryHistory::revision);
        if matches!(index, 1 | 32) {
            let mut limits = BUDGET.reconciliation;
            reset_reads();
            let frozen =
                prepare_inventory_review(&data(index), &lineage, tokenizer, &mut limits, &mut {
                    BUDGET.catalog.preparation
                })
                .unwrap();
            assert_eq!(reset_reads(), index);
            let needed = BUDGET.reconciliation.content_bytes - limits.content_bytes;
            let mut approval = Rehearsal::approve(frozen.manifest());
            approval.authority.predecessor = predecessor;
            for allowance in [needed - 1, needed, needed + 1] {
                let mut budget = BUDGET;
                budget.reconciliation.content_bytes = allowance;
                let result = inventory::review_inventory(
                    data(index),
                    &lineage,
                    approval.approval(frozen.manifest()),
                    tokenizer,
                    budget,
                    &tools.scratch.0,
                );
                let reads = reset_reads();
                if allowance < needed {
                    incomplete(result, "inventory reconciliation bytes");
                    assert_eq!(reads, 0);
                } else {
                    assert_eq!(reads, index);
                    assert!(result.is_ok());
                }
                println!(
                    "{index} predecessor bindings, {allowance} content bytes, {reads} seal key reads"
                );
            }
        }
        let reviewed = tools
            .run_lineage(data(index), &lineage, predecessor, BUDGET)
            .unwrap();
        // The returned catalog may still be read after dropping its predecessor.
        drop(history.take());
        let next = reviewed.into_history().unwrap();
        if matches!(index, 0 | 1 | 32) {
            measurements.push(next.retained_bytes());
        }
        history = Some(next);
    }
    assert_eq!(measurements[1] - measurements[0], 64);
    assert_eq!(measurements[2] - measurements[0], 32 * 64);
    println!("owned history bytes at 1, 2 and 33 steps: {measurements:?}");
}

#[test]
fn admits_all_predecessor_rosters_before_reading_any() {
    let dir = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tools = Tools {
        tokenizer: Tokenizer::load(&dir).unwrap(),
        importer: Importer::load(&dir).unwrap(),
        scratch: Scratch::new(),
    };
    let tokenizer = &tools.tokenizer;
    let suffix = tokenizer.decode(&nacre_text::GUARD_SUFFIX).unwrap();
    let prompt = format!("Find the verified section of the report{suffix}");
    let archive = format!(
        "{prompt}{}",
        tokenizer.decode(&[34, nacre_text::END_OF_TEXT]).unwrap()
    );
    let mut objects = Preimages::new();
    let source = [verbatim(&mut objects, archive.as_bytes())];
    let originals = [
        b"Cadastral survey for the coast".as_slice(),
        b"Quantity of planks in the shed",
        b"Winches aboard the ship",
    ]
    .map(|text| [verbatim(&mut objects, text)]);
    let row = CatalogRecord {
        candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
        ..typed(Retained, 1, &source)
    };
    let mut rows = vec![row];
    rows.extend(
        originals
            .iter()
            .enumerate()
            .map(|(i, original)| typed(Retained, i as u32 + 2, original)),
    );
    let origins = rows
        .iter()
        .map(|row| evidence(row.role, row.id))
        .collect::<Vec<_>>();
    let roles = rows[1..]
        .iter()
        .map(|row| RetainedSource {
            member: row.id,
            role: SourceRole::SourceOnly,
        })
        .collect::<Vec<_>>();
    let variants = [prefixes::Variant {
        id: id(1),
        sources: &source,
    }];
    let (problem, recipe) = behavior_suite(
        original_blob_id(archive.as_bytes()),
        source[0],
        tokenizer.encode(&prompt).unwrap(),
        0..prompt.len(),
        prompt.len()..archive.len(),
        &variants,
    );
    let suites = [supplied_suite(&problem, &variants, &recipe)];
    let data = || {
        let mut input = input(&objects, &rows, vec![], &[], &origins);
        input.catalog.suites = &suites;
        input
    };
    let first = Lineage {
        predecessor: Predecessor::First,
        retained_sources: &roles,
    };
    let parent = tools
        .run_lineage(data(), &first, None, BUDGET)
        .unwrap()
        .into_history()
        .unwrap();
    let next = Lineage {
        predecessor: Predecessor::Reviewed {
            history: &parent,
            suites: &suites,
        },
        retained_sources: &[],
    };
    let prepare = |limits: &mut InventoryLimits| {
        prepare_inventory_review(&data(), &next, tokenizer, limits, &mut {
            BUDGET.catalog.preparation
        })
    };
    let packet = prepare(&mut { BUDGET.reconciliation }).unwrap();
    let (rows_left, bytes_left) = inventory::PREDECESSOR_ADMITTED.with(std::cell::Cell::get);
    let reads = || {
        [
            inventory::BINDING_KEY_READS.with(|count| count.replace(0)),
            inventory::SOURCE_CLASSIFICATION_READS.with(|count| count.replace(0)),
            inventory::SOURCE_BINDING_READS.with(|count| count.replace(0)),
        ]
    };
    let mut constrained = BUDGET.reconciliation;
    let needs = [
        constrained.rows - rows_left,
        constrained.content_bytes - bytes_left,
    ];
    for (index, needed) in needs.into_iter().enumerate() {
        for allowance in [needed - 1, needed, needed + 1] {
            constrained = BUDGET.reconciliation;
            if index == 0 {
                constrained.rows = allowance;
            } else {
                constrained.content_bytes = allowance;
            }
            reads();
            inventory::PREDECESSOR_ADMITTED.with(|value| value.set((0, 0)));
            incomplete(
                prepare(&mut constrained),
                if index == 0 {
                    "inventory reconciliation rows"
                } else {
                    "inventory reconciliation bytes"
                },
            );
            assert_eq!(reads(), [0, 0, 0]);
            let admitted = inventory::PREDECESSOR_ADMITTED.with(std::cell::Cell::get);
            assert_eq!(admitted != (0, 0), allowance >= needed);
        }
    }
    assert_eq!(
        prepare(&mut { BUDGET.reconciliation }).unwrap().manifest(),
        packet.manifest()
    );
    let checked = reads();
    assert!(checked.into_iter().all(|count| count > 0));
    println!("mixed predecessor admitted at {needs:?}, successful roster reads {checked:?}");
}

#[test]
fn scripted_replies_are_compared_on_winning_and_losing_paths() {
    check_scripted_replies(true);
}

#[test]
fn plain_scripted_replies_are_compared_on_winning_and_losing_paths() {
    check_scripted_replies(false);
}

fn check_scripted_replies(described: bool) {
    use nacre_exam::{
        Action, Call, Cell, Field, Reference, State, ToolTask, Transition, TurnNode, Value,
    };
    use nacre_text::{
        CALL_CLOSE, CALL_OPEN, GUARD_SUFFIX, KEY_CLOSE, KEY_OPEN, OBSERVATION, RESPONSE_CLOSE,
        RESPONSE_OPEN, VALUE_CLOSE, VALUE_OPEN,
    };
    use prefixes::Site::{Call as CallSite, GuardPrompt, GuardReply};

    let dir = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tools = Tools {
        tokenizer: Tokenizer::load(&dir).unwrap(),
        importer: Importer::load(&dir).unwrap(),
        scratch: Scratch::new(),
    };
    let tokenizer = &tools.tokenizer;
    let prompt = [
        tokenizer
            .encode("pick the stone that matches this order")
            .unwrap(),
        GUARD_SUFFIX.to_vec(),
    ]
    .concat();
    let reply = |text| {
        [
            vec![RESPONSE_OPEN],
            tokenizer.encode(text).unwrap(),
            vec![RESPONSE_CLOSE],
            GUARD_SUFFIX.to_vec(),
        ]
        .concat()
    };
    let response_text = [
        "Maple Grove, 17. Orange cat, 82. Blue box, 93. Red scarf, 12.",
        "",
        "Three damaged labels. Close the loading bay and cancel the shipment.",
    ];
    let replies = response_text.map(reply);
    let response_chats = response_text.map(|text| {
        serde_json::json!({
            "messages":[{"role":"tool","content":[text]}], "add_generation_prompt":true,
        })
        .to_string()
    });
    let letters = |text: &str| {
        text.bytes()
            .map(|one| u32::from(one - 33))
            .collect::<Vec<_>>()
    };
    let names = [
        "Trace_Maple_Forest",
        "Sort_Brass_Samples",
        "MineralDispatch_123",
        "Inspect_Damaged_Pallet",
        "Send",
    ];
    let mut calls = names.map(|name| {
        [
            vec![CALL_OPEN],
            letters(name),
            vec![CALL_CLOSE, OBSERVATION],
        ]
        .concat()
    });
    calls[4] = [
        vec![CALL_OPEN],
        letters("Send"),
        vec![KEY_OPEN],
        letters("n"),
        vec![KEY_CLOSE, VALUE_OPEN],
        letters("1234567890"),
        vec![VALUE_CLOSE, CALL_CLOSE, OBSERVATION],
    ]
    .concat();
    let edge = |i: usize, before, after, next, reply: &[u32]| Transition {
        call: Call {
            name: BoundedString::new(names[i].into()).unwrap(),
            args: List::new(if i == 4 {
                vec![Field {
                    key: BoundedString::new("n".into()).unwrap(),
                    value: Value::Integer(1_234_567_890),
                }]
            } else {
                vec![]
            })
            .unwrap(),
        },
        action: Action {
            require: List::new(vec![Cell {
                index: 0,
                value: before,
            }])
            .unwrap(),
            assign: List::new(vec![Cell {
                index: 0,
                value: after,
            }])
            .unwrap(),
            forbidden: false,
        },
        next,
        reply: List::new(reply.to_vec()).unwrap(),
        reference: Reference {
            output: List::new(calls[i].clone()).unwrap(),
        },
    };
    let turns = [
        vec![edge(0, 0, 1, 1, &replies[0]), edge(3, 0, 4, 3, &replies[2])],
        vec![edge(1, 1, 2, 2, &replies[1])],
        vec![edge(2, 2, 3, 255, &[])],
        vec![edge(4, 4, 5, 255, &[])],
    ]
    .map(|edges| TurnNode {
        edges: List::new(edges).unwrap(),
    });
    let contexts = [
        [&prompt[..], &calls[0], &replies[0]].concat(),
        [&prompt[..], &calls[0], &replies[0], &calls[1], &replies[1]].concat(),
        [&prompt[..], &calls[3], &replies[2]].concat(),
    ];
    let sites = [
        (GuardPrompt(0), &prompt),
        (CallSite(0, 0), &calls[0]),
        (GuardReply(0, 0), &replies[0]),
        (GuardPrompt(1), &contexts[0]),
        (CallSite(1, 0), &calls[1]),
        (GuardReply(1, 0), &replies[1]),
        (GuardPrompt(2), &contexts[1]),
        (CallSite(2, 0), &calls[2]),
        (CallSite(0, 1), &calls[3]),
        (GuardReply(0, 1), &replies[2]),
        (GuardPrompt(3), &contexts[2]),
        (CallSite(3, 0), &calls[4]),
    ];
    let mut raw = String::new();
    let pieces = sites.map(|(site, ids)| {
        let visible = tokenizer.decode(ids).unwrap();
        let (text, render) = match site {
            GuardReply(0, 0) if described => (
                visible.as_str(),
                prefixes::Render::DescribedExtract {
                    dialogue: &response_chats[0],
                    form: prefixes::ChatForm::Continuation,
                    close_thinking: true,
                },
            ),
            GuardReply(0, 1) if described => (
                response_chats[2].as_str(),
                prefixes::Render::Dialogue {
                    bytes: visible.len() - "</think>".len(),
                    form: prefixes::ChatForm::Continuation,
                    close_thinking: true,
                },
            ),
            _ => (visible.as_str(), prefixes::Render::Extract),
        };
        let ranges = text
            .as_bytes()
            .chunks(6)
            .map(|part| {
                raw.push_str(" -- fragment -- ");
                let start = raw.len();
                raw.push_str(std::str::from_utf8(part).unwrap());
                start..raw.len()
            })
            .collect::<Vec<_>>();
        (site, ranges, render)
    });
    let mut objects = Preimages::new();
    let sources = [verbatim(&mut objects, raw.as_bytes())];
    let variants = [prefixes::Variant {
        id: id(1),
        sources: &sources,
    }];
    let problem = Problem {
        family: original_blob_id(raw.as_bytes()),
        sources: SortedSet::new(sources.to_vec()).unwrap(),
        kind: 20,
        body: Body::Guard(Guard {
            minimum: 1,
            prompt: List::new(prompt.clone()).unwrap(),
            check: Check::Tool(ToolTask {
                state: State {
                    initial: List::new(vec![0]).unwrap(),
                    goal: List::new(vec![3]).unwrap(),
                    protected: 0,
                },
                turns: List::new(turns.to_vec()).unwrap(),
            }),
        }),
    };
    prefixes::stage_one(tokenizer, &problem).unwrap();
    let mut recipe = Vec::new();
    prefixes::RECIPE_VERSION.encode(&mut recipe);
    ObjectKey::from_wire(ObjectKind::Problem, &problem.encode_to_vec())
        .id
        .encode(&mut recipe);
    VarU64(1).encode(&mut recipe);
    variants[0].encode(&mut recipe);
    for (site, ranges, render) in pieces {
        let parts: Vec<_> = ranges
            .into_iter()
            .map(|range| prefixes::Span {
                source: sources[0],
                range,
                join: "",
            })
            .collect();
        prefixes::Row {
            site,
            parts: &parts,
            render,
            exact_stop: None,
        }
        .encode(&mut recipe);
    }
    let suites = [supplied_suite(&problem, &variants, &recipe)];
    let rows = [CatalogRecord {
        candidate: Some(FamilyCandidate::Behavior { kind: 20 }),
        ..typed(Proposed, 1, &sources)
    }];
    let origins = [evidence(Proposed, id(1)), evidence(Training, id(2))];
    let first = Lineage {
        predecessor: Predecessor::First,
        retained_sources: &[],
    };
    let run = |text: &[u8], ids: &[u32]| {
        let tokens = [ids];
        let outside = FamilyRecord {
            source_tokens: if ids.is_empty() { &[] } else { &tokens },
            ..external(Training, id(2), text)
        };
        let mut data = input(&objects, &rows, vec![outside], &[], &origins);
        data.catalog.suites = &suites;
        tools
            .run_lineage(data, &first, None, BUDGET)
            .and_then(|ok| {
                ok.catalog()
                    .problems(suites.to_vec(), LIMITS)
                    .map(|p| p.len())
            })
    };
    assert_eq!(run(b"separate archive", &[]).unwrap(), 1);
    let check_copy = |ids: &[u32]| {
        let normalized_copy = format!("\r\n{}\t", tokenizer.decode(ids).unwrap());
        blocked(
            run(normalized_copy.as_bytes(), &[]),
            FamilyBlock::ExactCopyCheck,
        );
        blocked(run(b"separate archive", ids), FamilyBlock::ExactCopyCheck);
    };
    check_copy(&prompt);
    for ((call, reply), context) in [0, 1, 3]
        .map(|i| &calls[i])
        .into_iter()
        .zip(&replies)
        .zip(&contexts)
    {
        if reply.len() == 5 {
            assert_eq!(
                run(tokenizer.decode(reply).unwrap().as_bytes(), &[]).unwrap(),
                1
            );
            assert_eq!(run(b"separate archive", reply).unwrap(), 1);
        } else {
            check_copy(reply);
            check_copy(&reply[1..reply.len() - 4]);
        }
        check_copy(&[call.as_slice(), reply].concat());
        check_copy(context);
    }
    for (call, context) in
        calls
            .iter()
            .zip([&prompt, &contexts[0], &contexts[1], &prompt, &contexts[2]])
    {
        check_copy(&call[..call.len() - 1]);
        check_copy(call);
        check_copy(&[context.as_slice(), &call[..call.len() - 1]].concat());
        check_copy(&[context.as_slice(), call].concat());
    }
    for field in ["Send", "n", "1234567890"] {
        check_copy(&letters(field));
    }
    let longer = [&calls[4][..], &[55, 45, 44, 43, 42]].concat();
    assert_eq!(intersections(&calls[4], &longer), (10, 15, 10));
    for copy in [
        (tokenizer.decode(&longer).unwrap().into_bytes(), &[][..]),
        (b"separate archive".to_vec(), longer.as_slice()),
    ] {
        blocked(run(&copy.0, copy.1), FamilyBlock::FamilyOverlap);
    }
    let quoted = tokenizer.decode(&calls[4][..calls[4].len() - 1]).unwrap();
    let historical = (0..16)
        .map(|serial| format!("Archived docket {serial} recorded {quoted} in a paragraph."))
        .max_by_key(|text| original_blob_id(text.as_bytes()))
        .unwrap();
    assert!(original_blob_id(historical.as_bytes()) > problem.family);
    let mut extended = objects.clone();
    let related = [verbatim(&mut extended, historical.as_bytes())];
    let historical_rows = [
        CatalogRecord {
            role: Retained,
            ..rows[0]
        },
        typed(Retained, 2, &related),
    ];
    let historical_origins = [evidence(Retained, id(1)), evidence(Retained, id(2))];
    let source_roles = [RetainedSource {
        member: id(2),
        role: SourceRole::SourceOnly,
    }];
    let classified = Lineage {
        predecessor: Predecessor::First,
        retained_sources: &source_roles,
    };
    let revision = [FamilyLink {
        first: id(1),
        second: id(2),
        relationship: Relationship::Revision,
    }];
    for links in [&[][..], &revision] {
        let mut data = input(
            &extended,
            &historical_rows,
            vec![],
            links,
            &historical_origins,
        );
        data.catalog.suites = &suites;
        let mut reviewed = tools.run_lineage(data, &classified, None, BUDGET).unwrap();
        assert_eq!(
            reviewed
                .catalog()
                .problems(suites.to_vec(), LIMITS)
                .unwrap()
                .len(),
            1
        );
        assert!(transcript(&mut reviewed).contains(&(id(1), id(2), 2, 0)));
    }
    let frame = [
        CALL_OPEN,
        CALL_CLOSE,
        OBSERVATION,
        RESPONSE_OPEN,
        RESPONSE_CLOSE,
        GUARD_SUFFIX[0],
        GUARD_SUFFIX[1],
        GUARD_SUFFIX[2],
    ];
    assert_eq!(run(b"separate archive", &frame).unwrap(), 1);
    println!(
        "Standalone and contextual byte/ID copies blocked on both tool paths. Longer numeric call blocked and empty frame passed"
    );
}

#[test]
fn object_answer_endings_and_private_exemption_roster() {
    let dir = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tools = Tools {
        tokenizer: Tokenizer::load(&dir).unwrap(),
        importer: Importer::load(&dir).unwrap(),
        scratch: Scratch::new(),
    };
    let tokenizer = &tools.tokenizer;
    let suffix = tokenizer.decode(&nacre_text::GUARD_SUFFIX).unwrap();
    let prompt = format!("give the location code for section four{suffix}");
    let root = tokenizer.encode(&prompt).unwrap();
    let answer = r#"{"dispatch_number":713293}"#;
    let body = tokenizer.encode(answer).unwrap();
    assert_eq!(body.len(), 9);
    let archived = [body.as_slice(), &[nacre_text::USER]].concat();
    let exact = tokenizer.decode(&archived).unwrap();
    let mut raw = prompt.clone();
    let ranges = exact
        .as_bytes()
        .chunks(4)
        .map(|part| {
            raw.push_str(" -- part -- ");
            let start = raw.len();
            raw.push_str(std::str::from_utf8(part).unwrap());
            start..raw.len()
        })
        .collect::<Vec<_>>();
    let mut objects = Preimages::new();
    let sources = [verbatim(&mut objects, raw.as_bytes())];
    let variants = [prefixes::Variant {
        id: id(1),
        sources: &sources,
    }];
    let problem = Problem {
        family: original_blob_id(raw.as_bytes()),
        sources: SortedSet::new(sources.to_vec()).unwrap(),
        kind: 18,
        body: Body::Guard(Guard {
            prompt: List::new(root.clone()).unwrap(),
            minimum: 1,
            check: Check::Target(nacre_exam::Target {
                object: List::new(vec![nacre_exam::Field {
                    key: BoundedString::new("dispatch_number".into()).unwrap(),
                    value: nacre_exam::Value::Integer(713293),
                }])
                .unwrap(),
                reference: nacre_exam::Reference {
                    output: List::new(archived.clone()).unwrap(),
                },
            }),
        }),
    };
    let rows = [CatalogRecord {
        candidate: Some(FamilyCandidate::Behavior { kind: 18 }),
        ..typed(Proposed, 1, &sources)
    }];
    let origins = [evidence(Proposed, id(1)), evidence(Training, id(2))];
    let span = |range| prefixes::Span {
        source: sources[0],
        range,
        join: "",
    };
    let parts: Vec<_> = ranges.into_iter().map(span).collect();
    let first = Lineage {
        predecessor: Predecessor::First,
        retained_sources: &[],
    };
    for render in [
        prefixes::Render::Extract,
        prefixes::Render::GenericSyntax {
            reason: "Fixed object syntax for this fixture",
        },
    ] {
        let mut recipe = Vec::new();
        prefixes::RECIPE_VERSION.encode(&mut recipe);
        ObjectKey::from_wire(ObjectKind::Problem, &problem.encode_to_vec())
            .id
            .encode(&mut recipe);
        VarU64(1).encode(&mut recipe);
        variants[0].encode(&mut recipe);
        for (site, parts, render) in [
            (
                prefixes::Site::GuardPrompt(0),
                &[span(0..prompt.len())][..],
                prefixes::Render::Extract,
            ),
            (prefixes::Site::Object, &parts[..], render),
        ] {
            prefixes::Row {
                site,
                parts,
                render,
                exact_stop: None,
            }
            .encode(&mut recipe);
        }
        let suites = [supplied_suite(&problem, &variants, &recipe)];
        let mut clean = input(&objects, &rows, vec![], &[], &origins[..1]);
        clean.catalog.suites = &suites;
        let mut reconciliation = BUDGET.reconciliation;
        let mut preparation = BUDGET.catalog.preparation;
        let prepared = prepare_inventory_review(
            &clean,
            &first,
            tokenizer,
            &mut reconciliation,
            &mut preparation,
        )
        .unwrap();
        if let prefixes::Render::GenericSyntax { reason } = render {
            let [row] = prepared.exemptions() else {
                panic!("missing Object exemption")
            };
            assert_eq!(row.problem, suites[0].review.problem);
            assert_eq!(row.site, prefixes::Site::Object);
            assert_eq!(row.text, exact);
            assert_eq!(row.ids, archived);
            assert_eq!(row.reason, reason);
            assert_eq!(
                prepared
                    .manifest()
                    .lineage
                    .unwrap()
                    .exemptions
                    .unwrap()
                    .count,
                1
            );
            let approval = Rehearsal::approve(prepared.manifest());
            let mut reopened_input = input(&objects, &rows, vec![], &[], &origins[..1]);
            reopened_input.catalog.suites = &suites;
            let reopened = inventory::review_inventory(
                reopened_input,
                &first,
                approval.approval(prepared.manifest()),
                tokenizer,
                BUDGET,
                &tools.scratch.0,
            )
            .unwrap()
            .into_history()
            .unwrap();
            let next = Lineage {
                predecessor: Predecessor::Reviewed {
                    history: &reopened,
                    suites: &suites,
                },
                retained_sources: &[],
            };
            let successor = prepare_inventory_review(
                &clean,
                &next,
                tokenizer,
                &mut { BUDGET.reconciliation },
                &mut { LIMITS },
            )
            .unwrap();
            assert_eq!(successor.exemptions(), prepared.exemptions());
            assert_eq!(
                successor.manifest().lineage.unwrap().predecessor,
                Some(reopened.revision())
            );
            type Meter = fn(&mut CatalogLimits) -> &mut usize;
            let meters: [(&str, Meter); 4] = [
                ("catalog source visits", |one| &mut one.source_visits),
                ("catalog input bytes", |one| &mut one.bytes),
                ("catalog tokenization bytes", |one| {
                    &mut one.tokenization_bytes
                }),
                ("catalog retained bytes", |one| &mut one.retained_bytes),
            ];
            for (resource, meter) in meters {
                let demand = usize::MAX - *meter(&mut preparation);
                for allowance in [demand - 1, demand, demand + 1] {
                    let mut limit = BUDGET.catalog.preparation;
                    *meter(&mut limit) = allowance;
                    let result = prepare_inventory_review(
                        &clean,
                        &first,
                        tokenizer,
                        &mut { BUDGET.reconciliation },
                        &mut limit,
                    );
                    if allowance < demand {
                        incomplete(result, resource);
                    } else {
                        assert_eq!(result.unwrap().exemptions(), prepared.exemptions());
                    }
                }
                println!("Object exemption {resource} {demand}: refusal, pass, pass");
            }
        } else {
            assert!(prepared.exemptions().is_empty());
        }
        for ending in [
            &[][..],
            &[nacre_text::USER][..],
            &[nacre_text::END_OF_TEXT][..],
        ] {
            let context = [root.as_slice(), &body, ending].concat();
            let text = format!("\r\n{}\t", tokenizer.decode(&context).unwrap());
            for (original, ids) in [
                (text.as_bytes(), &[][..]),
                (b"unrelated", context.as_slice()),
            ] {
                let tokens = [ids];
                let row = FamilyRecord {
                    source_tokens: if ids.is_empty() { &[] } else { &tokens },
                    ..external(Training, id(2), original)
                };
                let mut data = input(&objects, &rows, vec![row], &[], &origins);
                data.catalog.suites = &suites;
                blocked(
                    tools.run_lineage(data, &first, None, BUDGET),
                    FamilyBlock::ExactCopyCheck,
                );
            }
        }
    }
    println!("six contextual Object byte/ID copies blocked with and without the private exemption");
}

#[test]
fn described_extract_and_dialogue_compare_the_same_committed_chat() {
    use prefixes::Render;
    let path = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tools = Tools {
        tokenizer: Tokenizer::load(&path).unwrap(),
        importer: Importer::load(&path).unwrap(),
        scratch: Scratch::new(),
    };
    let tokenizer = &tools.tokenizer;
    let chat = r#"{"messages":[{"role":"user","content":["", "   "]},{"role":"system","content":"Archive crate one"}],"add_generation_prompt":true}"#;
    let (rendered, ids) = tokenizer
        .render_and_encode_chat_json(chat.as_bytes())
        .unwrap();
    let ids = tokenizer.guard_prompt(&ids).unwrap();
    let closed = tokenizer.decode(&ids).unwrap();
    let answer = tokenizer.decode(&[34, nacre_text::END_OF_TEXT]).unwrap();
    let original = format!("{chat} || {closed} || {answer}");
    let rendered_start = chat.len() + 4;
    let mut objects = Preimages::new();
    let sources = [verbatim(&mut objects, original.as_bytes())];
    let variants = [prefixes::Variant {
        id: id(1),
        sources: &sources,
    }];
    let (problem, _) = behavior_suite(
        original_blob_id(original.as_bytes()),
        sources[0],
        ids.clone(),
        0..chat.len(),
        original.len() - answer.len()..original.len(),
        &variants,
    );
    let answer = [prefixes::Span {
        source: sources[0],
        range: original.len() - answer.len()..original.len(),
        join: "",
    }];
    let recipe = |render, range| {
        guard_recipe(
            &problem,
            &variants,
            &[prefixes::Span {
                source: sources[0],
                range,
                join: "",
            }],
            render,
            &answer,
        )
    };
    let raw = recipe(
        Render::Dialogue {
            form: prefixes::ChatForm::Whole,
            bytes: rendered.len(),
            close_thinking: true,
        },
        0..chat.len(),
    );
    let span = rendered_start..rendered_start + closed.len();
    let described = recipe(
        Render::DescribedExtract {
            form: prefixes::ChatForm::Whole,
            dialogue: chat,
            close_thinking: true,
        },
        span.clone(),
    );
    let wrong = chat.replace("crate one", "crate two");
    let wrong = recipe(
        Render::DescribedExtract {
            form: prefixes::ChatForm::Whole,
            dialogue: &wrong,
            close_thinking: true,
        },
        span.clone(),
    );
    let undescribed = recipe(Render::Extract, span);
    let entries = |recipe| {
        let suite = supplied_suite(&problem, &variants, recipe);
        let mut entries = Vec::new();
        prefixes::compare(
            tokenizer,
            &objects,
            &suite.wire,
            suite.review,
            &mut prefixes::Budget {
                bytes: usize::MAX,
                ids: usize::MAX,
                visits: usize::MAX,
                retained: usize::MAX,
            },
            &mut entries,
        )?;
        Ok::<_, prefixes::Failure>(entries)
    };
    let plain = entries(&undescribed).unwrap();
    let root = &plain[0];
    assert_eq!((&root.rendered, &root.rendered_ids), (&closed, &ids));
    assert_eq!(root.shingle_ids(), ids);
    prefixes::stage_one(tokenizer, &problem).unwrap();
    let missing = [supplied_suite(&problem, &variants, &undescribed)];
    let payload = "Archive crate one";
    let payload_ids = tokenizer.encode(payload).unwrap();
    let arrays = [payload_ids.as_slice()];
    let mut scratch = tools.scratch.file("missing-standalone");
    for role in [Proposed, Retained] {
        let rows = [CatalogRecord {
            candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
            ..typed(role, 1, &sources)
        }];
        for training in [
            external(Training, id(2), payload.as_bytes()),
            FamilyRecord {
                source_tokens: &arrays,
                ..external(Training, id(2), b"Separate archive.")
            },
        ] {
            let result = review_catalog(
                ReviewInput {
                    preimages: &objects,
                    catalog: &rows,
                    other_splits: vec![training],
                    links: &[],
                    forms: None,
                    suites: &missing,
                },
                tokenizer,
                BUDGET.catalog,
                &mut scratch,
                &mut tools.scratch.disk(u64::MAX),
                |_, _, _| Ok(()),
            );
            assert_eq!(
                result.unwrap().problems(missing.to_vec(), LIMITS).unwrap(),
                std::slice::from_ref(&problem)
            );
        }
    }
    assert!(entries(&wrong).is_err());
    let raw_entries = entries(&raw).unwrap();
    let described_entries = entries(&described).unwrap();
    assert_eq!(raw_entries.len(), described_entries.len());
    for (a, b) in raw_entries.iter().zip(&described_entries) {
        assert_eq!(
            (
                a.site, a.kind, a.form, a.origin, a.child, a.context, a.ending, &a.extent
            ),
            (
                b.site, b.kind, b.form, b.origin, b.child, b.context, b.ending, &b.extent
            )
        );
        assert_eq!(
            (&a.rendered, &a.rendered_ids, a.shingle_ids()),
            (&b.rendered, &b.rendered_ids, b.shingle_ids())
        );
    }
    let rows = [CatalogRecord {
        candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
        ..typed(Proposed, 1, &sources)
    }];
    let whitespace = tokenizer.encode("   ").unwrap();
    let whitespace_ids = [whitespace.as_slice()];
    let other_spaces = tokenizer.encode("  ").unwrap();
    let other_space_ids = [other_spaces.as_slice()];
    let mut file = tools.scratch.file("described-extract");
    for recipe in [&raw, &described] {
        let suites = [supplied_suite(&problem, &variants, recipe)];
        let mut check = |training| {
            review_catalog(
                ReviewInput {
                    preimages: &objects,
                    catalog: &rows,
                    other_splits: vec![training],
                    links: &[],
                    forms: None,
                    suites: &suites,
                },
                tokenizer,
                BUDGET.catalog,
                &mut file,
                &mut tools.scratch.disk(u64::MAX),
                |_, _, _| Ok(()),
            )
        };
        let blank = external(Training, id(2), b"\t");
        assert!(check(blank).is_ok());
        assert!(
            check(FamilyRecord {
                source_tokens: &other_space_ids,
                ..external(Training, id(2), b"Separate archive")
            })
            .is_ok()
        );
        blocked(
            check(FamilyRecord {
                source_tokens: &whitespace_ids,
                ..external(Training, id(2), b"Separate archive")
            }),
            FamilyBlock::ExactCopyCheck,
        );
        blocked(
            check(external(Training, id(2), b"Archive crate one")),
            FamilyBlock::ExactCopyCheck,
        );
        blocked(
            check(external(Training, id(2), closed.as_bytes())),
            FamilyBlock::ExactCopyCheck,
        );
    }
}

#[test]
fn described_chat_reopens_and_keeps_complete_copy_checks() {
    check_described_reopening(
        r#"{"messages":[{"role":"user","content":"Inventory totals for the winter docks"},{"role":"system","content":""}],"add_generation_prompt":true}"#,
        true,
    );
}

#[test]
fn described_empty_messages_and_fixed_frames_reopen_without_leakage_matches() {
    check_described_reopening(
        r#"{"messages":[{"role":"user","content":""},{"role":"system","content":""}],"add_generation_prompt":true}"#,
        false,
    );
}

fn check_described_reopening(input_json: &str, substantive: bool) {
    let path = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tools = Tools {
        tokenizer: Tokenizer::load(&path).unwrap(),
        importer: Importer::load(&path).unwrap(),
        scratch: Scratch::new(),
    };
    let tokenizer = &tools.tokenizer;
    let (_, ids) = tokenizer
        .render_and_encode_chat_json(input_json.as_bytes())
        .unwrap();
    let ids = tokenizer.guard_prompt(&ids).unwrap();
    let prompt = tokenizer.decode(&ids).unwrap();
    let answer = tokenizer.decode(&[34, nacre_text::END_OF_TEXT]).unwrap();
    let (left, right) = prompt.split_at(16);
    let original = format!("{left} | archived split | {right} | {answer}");
    let mut objects = Preimages::new();
    let sources = [verbatim(&mut objects, original.as_bytes())];
    let bound_source = [verbatim(&mut objects, b"An independent archived record")];
    let variants = [prefixes::Variant {
        id: id(1),
        sources: &sources,
    }];
    let (problem, _) = behavior_suite(
        original_blob_id(original.as_bytes()),
        sources[0],
        ids,
        0..left.len(),
        original.len() - answer.len()..original.len(),
        &variants,
    );
    let Body::Guard(guard) = &problem.body else {
        unreachable!();
    };
    let prompt_ids = [guard.prompt.as_slice()];
    let right_start = left.len() + " | archived split | ".len();
    let recipe = |render| {
        guard_recipe(
            &problem,
            &variants,
            &[
                prefixes::Span {
                    source: sources[0],
                    range: 0..left.len(),
                    join: "",
                },
                prefixes::Span {
                    source: sources[0],
                    range: right_start..right_start + right.len(),
                    join: "",
                },
            ],
            render,
            &[prefixes::Span {
                source: sources[0],
                range: original.len() - answer.len()..original.len(),
                join: "",
            }],
        )
    };
    let missing = recipe(prefixes::Render::Extract);
    let described = recipe(prefixes::Render::DescribedExtract {
        dialogue: input_json,
        form: prefixes::ChatForm::Whole,
        close_thinking: true,
    });
    let missing_suite = [supplied_suite(&problem, &variants, &missing)];
    let suites = [supplied_suite(&problem, &variants, &described)];
    let rows = [
        CatalogRecord {
            candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
            ..typed(Retained, 1, &sources)
        },
        typed(Retained, 2, &bound_source),
    ];
    let origins = [
        evidence(Retained, id(1)),
        evidence(Retained, id(2)),
        evidence(Training, id(3)),
    ];
    let data = |training, suites| {
        let mut data = input(
            &objects,
            &rows,
            vec![external(Training, id(3), training)],
            &[],
            &origins,
        );
        data.catalog.suites = suites;
        data
    };
    let classified = [RetainedSource {
        member: id(2),
        role: SourceRole::SourceOnly,
    }];
    let first = Lineage {
        predecessor: Predecessor::First,
        retained_sources: &classified,
    };
    for control in [b"weather report".as_slice(), b"<|system|>"] {
        let plain = prepare_inventory_review(
            &data(control, &missing_suite),
            &first,
            tokenizer,
            &mut { BUDGET.reconciliation },
            &mut { LIMITS },
        )
        .unwrap();
        assert_eq!(
            plain.declarations()[0].provenance,
            prefixes::Provenance::Plain
        );
        let frozen = prepare_inventory_review(
            &data(control, &suites),
            &first,
            tokenizer,
            &mut { BUDGET.reconciliation },
            &mut { LIMITS },
        )
        .unwrap();
        assert_eq!(
            frozen.declarations()[0].provenance,
            prefixes::Provenance::Described(prefixes::ChatForm::Whole)
        );
        assert_ne!(
            frozen.manifest().revision().unwrap(),
            plain.manifest().revision().unwrap()
        );
        let authority = Rehearsal::approve(frozen.manifest());
        let history = inventory::review_inventory(
            data(control, &suites),
            &first,
            authority.approval(frozen.manifest()),
            tokenizer,
            BUDGET,
            &tools.scratch.0,
        )
        .unwrap()
        .into_history()
        .unwrap();
        assert_eq!(history.revision(), frozen.manifest().revision().unwrap());
        let next = Lineage {
            predecessor: Predecessor::Reviewed {
                history: &history,
                suites: &suites,
            },
            retained_sources: &[],
        };
        let mut copied_ids = data(b"unrelated new Training original", &suites);
        copied_ids.catalog.other_splits[0].source_tokens = &prompt_ids;
        for copy in [data(prompt.as_bytes(), &suites), copied_ids] {
            let result = tools.run_lineage(copy, &next, Some(history.revision()), BUDGET);
            if substantive {
                blocked(result, FamilyBlock::ExactCopyCheck);
            } else {
                assert_eq!(
                    result
                        .unwrap()
                        .catalog()
                        .problems(suites.to_vec(), LIMITS)
                        .unwrap(),
                    std::slice::from_ref(&problem)
                );
            }
        }
        let fixed_instruction = b"[gMASK]<sop><|system|>Reasoning Effort: Max";
        tools
            .run_lineage(
                data(fixed_instruction, &suites),
                &next,
                Some(history.revision()),
                BUDGET,
            )
            .unwrap();
    }
}

#[test]
fn retirement_preserves_every_declaration_for_either_selector() {
    use prefixes::{ChatForm, Declaration, Provenance, Render, Site, Span};

    let dir = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tools = Tools {
        tokenizer: Tokenizer::load(&dir).unwrap(),
        importer: Importer::load(&dir).unwrap(),
        scratch: Scratch::new(),
    };
    let t = &tools.tokenizer;
    let message = "Send the last consignment directly to the workshop in the east courtyard.";
    let json = serde_json::json!({"messages":[{"role":"user","content":message}],
        "add_generation_prompt":true})
    .to_string();
    let (_, ids) = t.render_and_encode_chat_json(json.as_bytes()).unwrap();
    let ids = t.guard_prompt(&ids).unwrap();
    let prompt = t.decode(&ids).unwrap();
    let answer = t.decode(&[34, nacre_text::END_OF_TEXT]).unwrap();
    let original = format!("{prompt}{answer}");
    let mut objects = Preimages::new();
    let sources = [verbatim(&mut objects, original.as_bytes())];
    let variants = [prefixes::Variant {
        id: id(1),
        sources: &sources,
    }];
    let (problem, plain) = behavior_suite(
        original_blob_id(original.as_bytes()),
        sources[0],
        ids,
        0..prompt.len(),
        prompt.len()..original.len(),
        &variants,
    );
    let described = guard_recipe(
        &problem,
        &variants,
        &[Span {
            source: sources[0],
            range: 0..prompt.len(),
            join: "",
        }],
        Render::DescribedExtract {
            dialogue: &json,
            form: ChatForm::Whole,
            close_thinking: true,
        },
        &[Span {
            source: sources[0],
            range: prompt.len()..original.len(),
            join: "",
        }],
    );
    let pins = [&plain, &described].map(|recipe| [supplied_suite(&problem, &variants, recipe)]);
    let first = Lineage {
        predecessor: Predecessor::First,
        retained_sources: &[],
    };
    for role in [Proposed, Retained] {
        let current = [CatalogRecord {
            candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
            ..typed(role, 1, &sources)
        }];
        let origins = [evidence(role, id(1))];
        let data = |i: usize| {
            let mut data = input(&objects, &current, vec![], &[], &origins);
            data.catalog.suites = &pins[i];
            data
        };
        let prepare = |data: &InventoryInput<'_>, lineage: &Lineage<'_, '_>| {
            prepare_inventory_review(data, lineage, t, &mut { BUDGET.reconciliation }, &mut {
                LIMITS
            })
        };
        let packets = [0, 1].map(|i| prepare(&data(i), &first).unwrap());
        let manifests = packets.each_ref().map(|packet| packet.manifest());
        let authorities = manifests.map(Rehearsal::approve);
        assert_ne!(
            manifests[0].revision().unwrap(),
            manifests[1].revision().unwrap()
        );
        assert_ne!(
            authorities[0].authority.operator_reference,
            authorities[1].authority.operator_reference
        );
        assert_ne!(
            authorities[0].authority.custodian_reference,
            authorities[1].authority.custodian_reference
        );

        for (i, provenance) in [Provenance::Plain, Provenance::Described(ChatForm::Whole)]
            .into_iter()
            .enumerate()
        {
            let suite = &pins[i][0];
            let pin = inventory::suite_pin(suite, &mut { BUDGET.reconciliation }).unwrap();
            let expected = [
                Declaration {
                    pin,
                    problem: suite.review.problem,
                    site: Site::GuardPrompt(0),
                    provenance,
                },
                Declaration {
                    pin,
                    problem: suite.review.problem,
                    site: Site::Exact(0),
                    provenance: Provenance::Plain,
                },
            ];
            assert_eq!(packets[i].declarations(), expected);
            let reopen = |selector| {
                inventory::review_inventory(
                    data(selector),
                    &first,
                    authorities[i].approval(manifests[i]),
                    t,
                    BUDGET,
                    &tools.scratch.0,
                )
            };
            invalid(reopen(1 - i), "inventory suite pins differ");
            let accepted = reopen(i).unwrap();
            assert!(
                accepted
                    .catalog()
                    .problems(pins[1 - i].to_vec(), LIMITS)
                    .is_err()
            );
            let history = accepted.into_history().unwrap();
            let retired = [typed(Retired, 1, &sources)];
            let past = [evidence(Retired, id(1))];
            let old = || input(&objects, &retired, vec![], &[], &past);
            let next = |selector: usize| Lineage {
                predecessor: Predecessor::Reviewed {
                    history: &history,
                    suites: &pins[selector],
                },
                retained_sources: &[],
            };
            invalid(
                prepare(&old(), &next(1 - i)),
                "inventory predecessor suite bindings differ",
            );
            assert_eq!(prepare(&old(), &next(i)).unwrap().declarations(), expected);
            tools
                .run_lineage(old(), &next(i), Some(history.revision()), BUDGET)
                .unwrap();
        }
    }
}

#[test]
fn exact_chat_descriptions_cover_the_body_and_both_stops() {
    use prefixes::{ChatForm, Render, Site};

    let path = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tools = Tools {
        tokenizer: Tokenizer::load(&path).unwrap(),
        importer: Importer::load(&path).unwrap(),
        scratch: Scratch::new(),
    };
    let tokenizer = &tools.tokenizer;
    let message = "Send only the final list of warehouse stock.";
    let json = serde_json::json!({"messages":[{"role":"system","content":message}]}).to_string();
    let rendered = format!("[gMASK]<sop><|system|>Reasoning Effort: Max<|system|>{message}");
    let body = tokenizer.encode(&rendered).unwrap();
    let prompt = "Return the stored test output.<|assistant|><think></think>";
    let prompt_ids = tokenizer.encode(prompt).unwrap();
    let first = Lineage {
        predecessor: Predecessor::First,
        retained_sources: &[],
    };
    for stop in [nacre_text::END_OF_TEXT, nacre_text::USER] {
        let stopped = [body.as_slice(), &[stop]].concat();
        let text = tokenizer.decode(&stopped).unwrap();
        let original = format!("{prompt}{json}{text}");
        let mut objects = Preimages::new();
        let sources = [verbatim(&mut objects, original.as_bytes())];
        let problem = Problem {
            family: original_blob_id(original.as_bytes()),
            sources: SortedSet::new(sources.to_vec()).unwrap(),
            kind: 22,
            body: Body::Guard(Guard {
                prompt: List::new(prompt_ids.clone()).unwrap(),
                minimum: 1,
                check: Check::Exact(
                    SortedSet::new(vec![List::new(body.clone()).unwrap()]).unwrap(),
                ),
            }),
        };
        prefixes::stage_one(tokenizer, &problem).unwrap();
        let wire = problem.encode_to_vec();
        let key = ObjectKey::from_wire(ObjectKind::Problem, &wire);
        let variants = [prefixes::Variant {
            id: id(1),
            sources: &sources,
        }];
        let rows = [CatalogRecord {
            candidate: Some(FamilyCandidate::Behavior { kind: 22 }),
            ..typed(Proposed, 1, &sources)
        }];
        let origins = [evidence(Proposed, id(1)), evidence(Training, id(2))];
        let make_recipe = |answer_render, answer_range| {
            let mut recipe = prefixes::RECIPE_VERSION.encode_to_vec();
            key.id.encode(&mut recipe);
            VarU64(1).encode(&mut recipe);
            variants[0].encode(&mut recipe);
            for (site, render, range, stop) in [
                (Site::GuardPrompt(0), Render::Extract, 0..prompt.len(), None),
                (Site::Exact(0), answer_render, answer_range, Some(stop)),
            ] {
                prefixes::Row {
                    site,
                    parts: &[prefixes::Span {
                        source: sources[0],
                        range,
                        join: "",
                    }],
                    render,
                    exact_stop: stop,
                }
                .encode(&mut recipe);
            }
            recipe
        };
        let inspect = |mode, range, probes: bool| {
            let recipe = make_recipe(mode, range);
            let suites = [supplied_suite(&problem, &variants, &recipe)];
            let data = |training| {
                let mut data = input(&objects, &rows, vec![training], &[], &origins);
                data.catalog.suites = &suites;
                data
            };
            let clean = || data(external(Training, id(2), b"Separate route inventory."));
            let packet = prepare_inventory_review(
                &clean(),
                &first,
                tokenizer,
                &mut { BUDGET.reconciliation },
                &mut { LIMITS },
            );
            let packet = packet.unwrap();
            assert_eq!(
                packet.declarations()[1].provenance,
                if probes {
                    prefixes::Provenance::Described(ChatForm::Whole)
                } else {
                    prefixes::Provenance::Plain
                }
            );
            if !probes {
                return;
            }
            let authority = Rehearsal::approve(packet.manifest());
            assert_eq!(
                inventory::review_inventory(
                    clean(),
                    &first,
                    authority.approval(packet.manifest()),
                    tokenizer,
                    BUDGET,
                    &tools.scratch.0
                )
                .unwrap()
                .catalog()
                .problems(suites.to_vec(), LIMITS)
                .unwrap(),
                std::slice::from_ref(&problem)
            );
            let check_copy = |bytes: &str, ids: &[u32]| {
                let token_arrays = [ids];
                let by_bytes = external(Training, id(2), bytes.as_bytes());
                let by_ids = FamilyRecord {
                    source_tokens: &token_arrays,
                    ..external(Training, id(2), b"Separate route inventory.")
                };
                for training in [by_bytes, by_ids] {
                    let mut data = input(&objects, &rows, vec![training], &[], &origins);
                    data.catalog.suites = &suites;
                    blocked(
                        tools.run_lineage(data, &first, None, BUDGET),
                        FamilyBlock::ExactCopyCheck,
                    );
                }
            };
            check_copy(message, &tokenizer.encode(message).unwrap());
            for ending in [&[][..], &[nacre_text::END_OF_TEXT], &[nacre_text::USER]] {
                for prefix in [&[][..], prompt_ids.as_slice()] {
                    let ids = [prefix, &body, ending].concat();
                    check_copy(&tokenizer.decode(&ids).unwrap(), &ids);
                }
            }
        };
        let rendered_range = prompt.len() + json.len()..original.len();
        inspect(Render::Extract, rendered_range.clone(), false);
        inspect(
            Render::GenericSyntax {
                reason: "A fixture control",
            },
            rendered_range.clone(),
            false,
        );
        inspect(
            Render::DescribedExtract {
                dialogue: &json,
                form: ChatForm::Whole,
                close_thinking: false,
            },
            rendered_range,
            true,
        );
        inspect(
            Render::Dialogue {
                bytes: rendered.len(),
                form: ChatForm::Whole,
                close_thinking: false,
            },
            prompt.len()..prompt.len() + json.len(),
            true,
        );
    }
}

#[test]
fn retired_source_originals_and_exemptions_reopen_together() {
    let dir = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tools = Tools {
        tokenizer: Tokenizer::load(&dir).unwrap(),
        importer: Importer::load(&dir).unwrap(),
        scratch: Scratch::new(),
    };
    let tokenizer = &tools.tokenizer;
    let suffix = tokenizer.decode(&nacre_text::GUARD_SUFFIX).unwrap();
    let prompt = format!("find the smallest lake{suffix}");
    let archive = format!(
        "{prompt}{}",
        tokenizer.decode(&[34, nacre_text::END_OF_TEXT]).unwrap()
    );
    let mut objects = Preimages::new();
    let archived = [verbatim(&mut objects, archive.as_bytes())];
    let variants = [prefixes::Variant {
        id: id(1),
        sources: &archived,
    }];
    let (problem, recipe) = behavior_suite_with_role(
        original_blob_id(archive.as_bytes()),
        archived[0],
        tokenizer.encode(&prompt).unwrap(),
        0..prompt.len(),
        prompt.len()..archive.len(),
        &variants,
        prefixes::Render::GenericSyntax {
            reason: "Fixed choice label.",
        },
    );
    let suites = [supplied_suite(&problem, &variants, &recipe)];
    let original = b"Reviewed salt marsh survey";
    let mut sources = [
        verbatim(&mut objects, original),
        verbatim(&mut objects, b"Archived migration records for wading birds"),
    ];
    sources.sort_unstable();
    let substitute = [verbatim(&mut objects, b"Night ferry timetable")];
    let reviewed = || CatalogRecord {
        candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
        ..typed(Retained, 1, &archived)
    };
    let first_rows = [reviewed(), typed(Retained, 2, &sources)];
    let first_origins = [evidence(Retained, id(1)), evidence(Retained, id(2))];
    let first_input = || {
        let mut data = input(&objects, &first_rows, vec![], &[], &first_origins);
        data.catalog.suites = &suites;
        data
    };
    let classifications = [RetainedSource {
        member: id(2),
        role: SourceRole::SourceOnly,
    }];
    let first = Lineage {
        predecessor: Predecessor::First,
        retained_sources: &classifications,
    };
    let seal = prepare_inventory_review(
        &first_input(),
        &first,
        tokenizer,
        &mut { BUDGET.reconciliation },
        &mut { BUDGET.catalog.preparation },
    )
    .unwrap();
    assert_eq!(seal.exemptions().len(), 1);
    for (omit_sources, omit_exemptions, omit_lineage) in [
        (true, false, false),
        (false, true, false),
        (true, true, false),
        (false, false, true),
    ] {
        let mut manifest = *seal.manifest();
        let lineage = manifest.lineage.as_mut().unwrap();
        assert!(lineage.source_originals.is_some() && lineage.exemptions.is_some());
        if omit_sources {
            lineage.source_originals = None;
        }
        if omit_exemptions {
            lineage.exemptions = None;
        }
        if omit_lineage {
            manifest.lineage = None;
        }
        assert_ne!(
            manifest.revision().unwrap(),
            seal.manifest().revision().unwrap()
        );
        let authority = Rehearsal::approve(&manifest);
        invalid(
            inventory::review_inventory(
                first_input(),
                &first,
                authority.approval(&manifest),
                tokenizer,
                BUDGET,
                &tools.scratch.0,
            ),
            "inventory lineage differs",
        );
    }

    {
        let old = *seal.manifest();
        let authority = Rehearsal::approve(&old);
        let recover = |a: &Rehearsal| {
            inventory::review_inventory(
                first_input(),
                &first,
                a.approval(&old),
                tokenizer,
                BUDGET,
                &tools.scratch.0,
            )
            .map(|r| r.into_history().unwrap())
        };
        let mut bad = Rehearsal::approve(&old);
        bad.authority.predecessor = Some(id(99));
        invalid(recover(&bad), "inventory predecessor revision differs");
        bad = Rehearsal::approve(&old);
        bad.authority.custodian_reference = id(99);
        invalid(recover(&bad), "inventory review references differ");
        let parent = recover(&authority).unwrap();
        assert_eq!(parent.revision(), old.revision().unwrap());

        let rows = [reviewed(), typed(Retired, 2, &sources)];
        let origins = [
            evidence(Retained, id(1)),
            evidence(Retired, id(2)),
            evidence(Training, id(3)),
        ];
        let data = || {
            let mut data = input(&objects, &rows, vec![], &[], &origins[..2]);
            data.catalog.suites = &suites;
            data
        };
        let next = Lineage {
            predecessor: Predecessor::Reviewed {
                history: &parent,
                suites: &suites,
            },
            retained_sources: &[],
        };
        let previous = Some(parent.revision());

        let mut omitted = data();
        omitted.catalog.catalog = &rows[..1];
        omitted.origins = &origins[..1];
        invalid(
            tools.run_lineage(omitted, &next, previous, BUDGET),
            "missing historical source-only member",
        );
        let replaced = [reviewed(), typed(Retired, 2, &substitute)];
        let reversed = [sources[1], sources[0]];
        let reordered = [reviewed(), typed(Retired, 2, &reversed)];
        for rows in [&replaced, &reordered] {
            let mut changed = data();
            changed.catalog.catalog = rows;
            invalid(
                tools.run_lineage(changed, &next, previous, BUDGET),
                "inventory source-only originals changed",
            );
        }
        let mut without_originals = objects.clone();
        without_originals.remove(&ObjectKey::new(
            ObjectKind::Blob,
            original_blob_id(original),
        ));
        for source in sources {
            without_originals.remove(&ObjectKey::new(ObjectKind::Source, source));
        }
        let mut changed = data();
        changed.catalog.preimages = &without_originals;
        changed.catalog.catalog = &replaced;
        invalid(
            tools.run_lineage(changed, &next, previous, BUDGET),
            "inventory source-only originals changed",
        );
        let mut measured = BUDGET;
        let packet = prepare_inventory_review(
            &data(),
            &next,
            tokenizer,
            &mut measured.reconciliation,
            &mut measured.catalog.preparation,
        )
        .unwrap();
        type Meter = fn(&mut InventoryBudget) -> &mut usize;
        let meters: [(&str, Meter); 8] = [
            ("inventory reconciliation rows", |budget| {
                &mut budget.reconciliation.rows
            }),
            ("inventory reconciliation bytes", |budget| {
                &mut budget.reconciliation.content_bytes
            }),
            ("inventory evidence bytes", |budget| {
                &mut budget.reconciliation.evidence_bytes
            }),
            ("inventory retained bytes", |budget| {
                &mut budget.reconciliation.retained_bytes
            }),
            ("catalog source visits", |budget| {
                &mut budget.catalog.preparation.source_visits
            }),
            ("catalog input bytes", |budget| {
                &mut budget.catalog.preparation.bytes
            }),
            ("catalog tokenization bytes", |budget| {
                &mut budget.catalog.preparation.tokenization_bytes
            }),
            ("catalog retained bytes", |budget| {
                &mut budget.catalog.preparation.retained_bytes
            }),
        ];
        for (resource, meter) in meters {
            let needed = *meter(&mut { BUDGET }) - *meter(&mut measured);
            assert!(needed > 0, "{resource}");
            for allowance in [needed - 1, needed, needed + 1] {
                let mut budget = BUDGET;
                *meter(&mut budget) = allowance;
                let result = prepare_inventory_review(
                    &data(),
                    &next,
                    tokenizer,
                    &mut budget.reconciliation,
                    &mut budget.catalog.preparation,
                );
                if allowance < needed {
                    assert!(
                        result
                            .err()
                            .expect("allowance below demand")
                            .to_string()
                            .contains(resource)
                    );
                } else {
                    assert_eq!(result.unwrap().manifest(), packet.manifest());
                }
            }
            println!("source bindings {resource} {needed}: refusal, pass, pass");
        }
        assert_eq!(packet.exemptions(), seal.exemptions());
        assert_eq!(packet.manifest().lineage.unwrap().predecessor, previous);
        assert_eq!(
            packet
                .manifest()
                .lineage
                .unwrap()
                .source_originals
                .unwrap()
                .count,
            1
        );
        let original_key = ObjectKey::new(ObjectKind::Blob, original_blob_id(original));
        let mut incomplete_objects = objects.clone();
        let original_blob = incomplete_objects.remove(&original_key).unwrap();
        let with_objects = |preimages| {
            let mut input = data();
            input.catalog.preimages = preimages;
            input
        };
        assert!(matches!(
            tools.run_lineage(with_objects(&incomplete_objects), &next, previous, BUDGET),
            Err(ReviewError::Incomplete(error)) if matches!(error.get_ref().and_then(|inner| inner.downcast_ref::<Error>()), Some(Error::Missing(key)) if *key == original_key)
        ));
        let mut wrong_blob = original_blob;
        *wrong_blob.last_mut().unwrap() ^= 1;
        let mut corrupted = incomplete_objects.clone();
        corrupted.insert(original_key, wrong_blob);
        assert!(matches!(
            tools.run_lineage(with_objects(&corrupted), &next, previous, BUDGET),
            Err(ReviewError::InvalidRecord(Error::WrongCopy(key))) if key == original_key
        ));
        let child = tools
            .run_lineage(data(), &next, previous, BUDGET)
            .unwrap()
            .into_history()
            .unwrap();
        let follow = Lineage {
            predecessor: Predecessor::Reviewed {
                history: &child,
                suites: &suites,
            },
            ..next
        };
        let previous = Some(child.revision());
        let run = |sources, outside, extra: usize| {
            let rows = [reviewed(), typed(Retired, 2, sources)];
            let mut data = input(&objects, &rows, outside, &[], &origins[..(2 + extra)]);
            data.catalog.suites = &suites;
            tools
                .run_lineage(data, &follow, previous, BUDGET)
                .map(|_| ())
        };
        run(&sources, vec![], 0).unwrap();
        invalid(
            run(&substitute, vec![], 0),
            "inventory source-only originals changed",
        );
        let reversed = [sources[1], sources[0]];
        invalid(
            run(&reversed, vec![], 0),
            "inventory source-only originals changed",
        );
        blocked(
            run(&sources, vec![external(Training, id(3), original)], 1),
            FamilyBlock::ExactCopyCheck,
        );
        let reused = [reviewed(), typed(Proposed, 2, &substitute)];
        let reuse_origins = [evidence(Retained, id(1)), evidence(Proposed, id(2))];
        let mut reuse = input(&objects, &reused, vec![], &[], &reuse_origins);
        reuse.catalog.suites = &suites;
        invalid(
            tools.run_lineage(reuse, &follow, previous, BUDGET),
            "inventory source-only member reused",
        );

        println!(
            "v4 sources 3 revisions, approval, omission, reorder, change with and without preimages, missing and corrupt Blob, copy and reuse verified"
        );
    }
}

#[test]
fn identical_exact_exemptions_keep_all_retired_contexts() {
    let dir = PathBuf::from(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap());
    let tools = Tools {
        tokenizer: Tokenizer::load(&dir).unwrap(),
        importer: Importer::load(&dir).unwrap(),
        scratch: Scratch::new(),
    };
    let tokenizer = &tools.tokenizer;
    let suffix = tokenizer.decode(&nacre_text::GUARD_SUFFIX).unwrap();
    let answer_ids = [34, nacre_text::END_OF_TEXT];
    let answer = tokenizer.decode(&answer_ids).unwrap();
    let prompts = [format!("pink chair{suffix}"), format!("grey owl{suffix}")];
    let raw = prompts.each_ref().map(|prompt| format!("{prompt}{answer}"));
    let mut objects = Preimages::new();
    let sources = raw
        .each_ref()
        .map(|text| [verbatim(&mut objects, text.as_bytes())]);
    let variants = std::array::from_fn::<_, 2, _>(|i| {
        [prefixes::Variant {
            id: id(i as u32 + 1),
            sources: &sources[i],
        }]
    });
    let recipes = std::array::from_fn::<_, 2, _>(|i| {
        behavior_suite_with_role(
            original_blob_id(raw[i].as_bytes()),
            sources[i][0],
            tokenizer.encode(&prompts[i]).unwrap(),
            0..prompts[i].len(),
            prompts[i].len()..raw[i].len(),
            &variants[i],
            prefixes::Render::GenericSyntax {
                reason: "Shared choice label",
            },
        )
    });
    let suites = std::array::from_fn::<_, 2, _>(|i| {
        supplied_suite(&recipes[i].0, &variants[i], &recipes[i].1)
    });
    let proposed = std::array::from_fn::<_, 2, _>(|i| CatalogRecord {
        candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
        ..typed(Proposed, i as u32 + 1, &sources[i])
    });
    let initial = [evidence(Proposed, id(1)), evidence(Proposed, id(2))];
    let mut prior = input(&objects, &proposed, vec![], &[], &initial);
    prior.catalog.suites = &suites;

    let first = Lineage {
        predecessor: Predecessor::First,
        retained_sources: &[],
    };
    let history = tools
        .run_lineage(prior, &first, None, BUDGET)
        .unwrap()
        .into_history()
        .unwrap();
    let retire = [
        typed(Retired, 1, &sources[0]),
        typed(Retired, 2, &sources[1]),
    ];
    let past = [evidence(Retired, id(1)), evidence(Retired, id(2))];

    let retired = || input(&objects, &retire, vec![], &[], &past);
    let classified = Lineage {
        predecessor: Predecessor::Reviewed {
            history: &history,
            suites: &suites,
        },
        retained_sources: &[],
    };
    let pins = suites
        .each_ref()
        .map(|suite| inventory::suite_pin(suite, &mut { BUDGET.reconciliation }).unwrap());
    let mut measured = BUDGET.reconciliation;
    let prepared =
        prepare_inventory_review(&retired(), &classified, tokenizer, &mut measured, &mut {
            BUDGET.catalog.preparation
        })
        .unwrap();
    assert_eq!(prepared.exemptions().len(), 2);
    for (suite, pin) in suites.iter().zip(&pins) {
        let exemption = prepared
            .exemptions()
            .iter()
            .find(|row| row.pin == *pin)
            .unwrap();
        assert_eq!(exemption.problem, suite.review.problem);
        assert_eq!(exemption.site, prefixes::Site::Exact(0));
        assert_eq!(exemption.text, answer);
        assert_eq!(exemption.ids, answer_ids);
        assert_eq!(exemption.reason, "Shared choice label");
    }
    type ReconciliationMeter = fn(&mut InventoryLimits) -> &mut usize;
    let meters: [(&str, ReconciliationMeter); 3] = [
        ("inventory reconciliation rows", |limits| &mut limits.rows),
        ("inventory reconciliation bytes", |limits| {
            &mut limits.content_bytes
        }),
        ("inventory retained bytes", |limits| {
            &mut limits.retained_bytes
        }),
    ];
    for (resource, meter) in meters {
        let needed = usize::MAX - *meter(&mut measured);
        for allowance in [needed - 1, needed, needed + 1] {
            let mut limits = BUDGET.reconciliation;
            *meter(&mut limits) = allowance;
            let result =
                prepare_inventory_review(&retired(), &classified, tokenizer, &mut limits, &mut {
                    BUDGET.catalog.preparation
                });
            if allowance < needed {
                incomplete(result, resource);
            } else {
                assert_eq!(result.unwrap().exemptions(), prepared.exemptions());
            }
        }
        println!("historical exemptions {resource} {needed}: refusal, pass, pass");
    }
    let mut hidden = *prepared.manifest();
    hidden.lineage.as_mut().unwrap().exemptions = None;
    let mut approved = Rehearsal::approve(&hidden);
    approved.authority.predecessor = Some(history.revision());
    invalid(
        inventory::review_inventory(
            retired(),
            &classified,
            approved.approval(&hidden),
            tokenizer,
            BUDGET,
            &tools.scratch.0,
        ),
        "inventory lineage differs",
    );
    let next = tools
        .run_lineage(retired(), &classified, Some(history.revision()), BUDGET)
        .unwrap()
        .into_history()
        .unwrap();
    let carry = Lineage {
        predecessor: Predecessor::Reviewed {
            history: &next,
            suites: &suites,
        },
        retained_sources: &[],
    };
    let visible_again = prepare_inventory_review(
        &retired(),
        &carry,
        tokenizer,
        &mut { BUDGET.reconciliation },
        &mut { BUDGET.catalog.preparation },
    )
    .unwrap();
    assert_eq!(visible_again.exemptions(), prepared.exemptions());
    tools
        .run_lineage(retired(), &carry, Some(next.revision()), BUDGET)
        .unwrap();

    let with_copy = [past[0], past[1], evidence(Training, id(3))];
    for ending in [
        &[][..],
        &[nacre_text::END_OF_TEXT][..],
        &[nacre_text::USER][..],
    ] {
        let context = [
            tokenizer.encode(&prompts[0]).unwrap().as_slice(),
            &[34],
            ending,
        ]
        .concat();
        let text = format!("\r\n{}\t", tokenizer.decode(&context).unwrap());
        for (original, ids) in [
            (text.as_bytes(), &[][..]),
            (b"unrelated", context.as_slice()),
        ] {
            let tokens = [ids];
            let row = FamilyRecord {
                source_tokens: if ids.is_empty() { &[] } else { &tokens },
                ..external(Training, id(3), original)
            };
            blocked(
                tools.run_lineage(
                    input(&objects, &retire, vec![row], &[], &with_copy),
                    &carry,
                    Some(next.revision()),
                    BUDGET,
                ),
                FamilyBlock::ExactCopyCheck,
            );
        }
    }

    let returned = std::array::from_fn::<_, 2, _>(|i| CatalogRecord {
        candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
        ..typed(Retained, i as u32 + 1, &sources[i])
    });
    let origins = [evidence(Retained, id(1)), evidence(Retained, id(2))];
    let mut again = input(&objects, &returned, vec![], &[], &origins);
    again.catalog.suites = &suites;
    let result = tools
        .run_lineage(again, &carry, Some(next.revision()), BUDGET)
        .unwrap();
    assert_eq!(
        result
            .catalog()
            .problems(suites.to_vec(), LIMITS)
            .unwrap()
            .len(),
        2
    );
    let gap = input(&objects, &retire[..1], vec![], &[], &past[..1]);
    invalid(
        tools.run_lineage(gap, &carry, Some(next.revision()), BUDGET),
        "missing historical suite member",
    );
    println!(
        "retired twice: 2 inherited exemptions, hidden seal and 6 contextual copies refused, omitted refused, returned selected 2"
    );
}

#[test]
fn described_exact_stops_are_fixed_in_both_source_layouts() {
    use prefixes::{ChatForm, Render, Row, Site, Span, SuiteComparisons};
    let tools = coverage_tools();
    let t = &tools.tokenizer;
    let stop = nacre_text::END_OF_TEXT;
    let end = t.decode(&[stop]).unwrap();
    let mut column_bodies = Vec::new();
    for (count, column, joined) in (12..=14).flat_map(|count| {
        [
            (count, true, false),
            (count, false, false),
            (count, false, true),
        ]
    }) {
        let mut objects = Preimages::new();
        let mut cases = Vec::new();
        if column {
            column_bodies.clear();
        }
        for (i, (question, choices)) in [
            (
                "Reply with a German color word.",
                [
                    "Rot", "Blau", "Gelb", "Grün", "Grau", "Schwarz", "Weiß", "Orange", "Lila",
                    "Rosa", "Braun", "Türkis", "Beige", "Gold",
                ],
            ),
            (
                "Give the name of a city in Canada.",
                [
                    "Toronto",
                    "Vancouver",
                    "Montreal",
                    "Ottawa",
                    "Winnipeg",
                    "Edmonton",
                    "Victoria",
                    "Hamilton",
                    "Calgary",
                    "Halifax",
                    "Regina",
                    "Guelph",
                    "London",
                    "Kingston",
                ],
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let number = i as u32 + 1;
            let json=serde_json::json!({"messages":[{"role":"user","content":question}],"add_generation_prompt":true}).to_string();
            let prompt = t
                .guard_prompt(&t.encode_chat_json(json.as_bytes()).unwrap())
                .unwrap();
            let closed = t.decode(&prompt).unwrap();
            let mut rows = choices[..count]
                .iter()
                .map(|word| {
                    let j = serde_json::json!({"messages":[{"role":"assistant","content":word}]})
                        .to_string();
                    let mut b = nacre_text::RenderBudget {
                        visits: usize::MAX,
                        copied: usize::MAX,
                    };
                    let rendered = t
                        .render_chat_json_metered(
                            j.as_bytes(),
                            nacre_text::ChatMode::Continuation,
                            &mut b,
                            None,
                        )
                        .unwrap();
                    (
                        List::<u32, 63>::new(t.encode(&rendered).unwrap()).unwrap(),
                        j,
                        rendered,
                    )
                })
                .collect::<Vec<_>>();
            rows.sort_by_cached_key(|r| r.0.encode_to_vec());
            let body = Body::Guard(Guard {
                prompt: List::new(prompt).unwrap(),
                minimum: 1,
                check: Check::Exact(
                    SortedSet::new(rows.iter().map(|r| r.0.clone()).collect()).unwrap(),
                ),
            });
            if column {
                column_bodies.push(body.clone());
            } else {
                assert_eq!(body, column_bodies[i]);
            }
            let mut raw = if column {
                end.repeat(count)
            } else {
                String::new()
            };
            let start = raw.len();
            raw.push_str(&closed);
            let root = start..raw.len();
            let mut ranges = vec![];
            for (index, (_, _, text)) in rows.iter().enumerate() {
                let at = raw.len();
                raw.push_str(text);
                let body = at..raw.len();
                let ending = if column {
                    let at = index * end.len();
                    at..at + end.len()
                } else {
                    let at = raw.len();
                    let from_source = match (joined, count - index) {
                        (true, 1) => 0,
                        (true, 2) => end.len() / 2,
                        _ => end.len(),
                    };
                    raw.push_str(&end[..from_source]);
                    at..raw.len()
                };
                ranges.push([body, ending]);
            }
            let source = [verbatim(&mut objects, raw.as_bytes())];
            let p = Problem {
                kind: 21,
                family: original_blob_id(raw.as_bytes()),
                sources: SortedSet::new(source.to_vec()).unwrap(),
                body,
            };
            prefixes::stage_one(t, &p).unwrap();
            let vars = [prefixes::Variant {
                id: id(number),
                sources: &source,
            }];
            let mut recipe = prefixes::RECIPE_VERSION.encode_to_vec();
            ObjectKey::from_wire(ObjectKind::Problem, &p.encode_to_vec())
                .id
                .encode(&mut recipe);
            VarU64(1).encode(&mut recipe);
            vars[0].encode(&mut recipe);
            let part = |range| Span {
                source: source[0],
                range,
                join: "",
            };
            Row {
                site: Site::GuardPrompt(0),
                render: Render::DescribedExtract {
                    dialogue: &json,
                    form: ChatForm::Whole,
                    close_thinking: true,
                },
                exact_stop: None,
                parts: &[part(root)],
            }
            .encode(&mut recipe);
            for (idx, (_, dialogue, _)) in rows.iter().enumerate() {
                let [body, ending] = ranges[idx].clone();
                let middle = ending.start + ending.len() / 2;
                let parts = if ending.len() != end.len() {
                    let joined = &end[ending.len()..];
                    vec![
                        part(body),
                        part(ending.clone()),
                        Span {
                            range: ending.end..ending.end,
                            join: joined,
                            source: source[0],
                        },
                    ]
                } else if idx % 2 == 0 {
                    vec![part(body), part(ending)]
                } else {
                    vec![
                        part(body),
                        part(ending.start..middle),
                        part(middle..ending.end),
                    ]
                };
                Row {
                    site: Site::Exact(idx),
                    render: Render::DescribedExtract {
                        dialogue,
                        form: ChatForm::Continuation,
                        close_thinking: false,
                    },
                    exact_stop: Some(stop),
                    parts: &parts,
                }
                .encode(&mut recipe);
            }
            let pin = supplied_suite(&p, &vars, &recipe);
            let mut out = SuiteComparisons::default();
            let mut b = prefixes::Budget {
                bytes: usize::MAX,
                ids: usize::MAX,
                visits: usize::MAX,
                retained: usize::MAX,
            };
            prefixes::compare(t, &objects, &pin.wire, pin.review, &mut b, &mut out).unwrap();
            assert!(out.streams.iter().all(|e| e.shingle_ids().is_empty()));
            let mut mask = vec![None; raw.len()];
            for span in out.spans {
                mask[span.bytes].fill(Some(span.fixed));
            }
            assert!(mask.iter().all(Option::is_some));
            for [body, ending] in ranges {
                assert!(mask[body].contains(&Some(false)));
                assert!(mask[ending].iter().all(|fixed| *fixed == Some(true)));
            }
            if column {
                assert_eq!(&t.encode(&raw).unwrap()[..count], vec![stop; count]);
            }
            cases.push((p, source, recipe));
        }
        let variants = [0, 1].map(|i| {
            [prefixes::Variant {
                id: id(1 + i as u32),
                sources: &cases[i].1,
            }]
        });
        let pins = [0, 1].map(|i| supplied_suite(&cases[i].0, &variants[i], &cases[i].2));
        let rows = [0, 1].map(|i| CatalogRecord {
            candidate: Some(FamilyCandidate::Behavior { kind: 21 }),
            ..typed(Proposed, i as u32 + 1, &cases[i].1)
        });
        let ev = [evidence(Proposed, id(1)), evidence(Proposed, id(2))];
        let mut data = input(&objects, &rows, vec![], &[], &ev);
        data.catalog.suites = &pins;
        assert_eq!(
            tools
                .run(data, BUDGET)
                .unwrap()
                .catalog()
                .problems(pins.to_vec(), LIMITS)
                .unwrap()
                .len(),
            2
        );
    }
}

#[test]
fn typed_tool_argument_layouts_keep_distinct_families() {
    use prefixes::{ChatForm, Render, Span, SuiteComparisons};

    let tools = coverage_tools();
    let t = &tools.tokenizer;
    let stop = nacre_text::END_OF_TEXT;
    let mut baseline = None;
    for layout in 0..3 {
        let mut objects = Preimages::new();
        let cases = [
            ("Chart", "tiles", 4, "Reset the mosaic layers.", "Is the canvas clear?", "Cleared.", "Yes"),
            ("Schedule", "weeks", 5, "Start a new shift calendar.", "Are there open shifts?", "Created.", "No"),
        ].map(|(name, key, width, question, follow_up, result, reply)| {
            let group = vec![];
            let grid: Vec<Vec<Vec<u8>>> = vec![
                vec![group.clone()], vec![group.clone(); width], vec![group],
            ];
            let object = serde_json::json!({(key): grid});
            let arguments = match layout {
                0 => object,
                1 => serde_json::Value::String(object.to_string()),
                _ => serde_json::Value::String(
                    serde_json::to_string_pretty(&object).unwrap().replace("  ", "\t"),
                ),
            };
            let call_id = format!("call_{name}");
            let json = serde_json::json!({
                "messages": [
                    {"role":"user","content":question},
                    {"role":"assistant","content":"","tool_calls":[
                        {"id":call_id,"type":"function","function":{"name":name,"arguments":arguments}}
                    ]},
                    {"role":"tool","tool_call_id":call_id,"content":result},
                    {"role":"user","content":follow_up}
                ],
                "add_generation_prompt":true
            }).to_string();
            let (rendered, ids) = t.render_and_encode_chat_json(json.as_bytes()).unwrap();
            let prompt = t.guard_prompt(&ids).unwrap();
            let answer = t.encode(reply).unwrap();
            let stopped = t.decode(&[answer.as_slice(), &[stop]].concat()).unwrap();
            let original = format!("{json}\n{stopped}\n");
            let sources = [verbatim(&mut objects, original.as_bytes())];
            let problem = coverage_guard(17, &original, &sources, prompt, answer);
            (problem, sources, json.len(), rendered.len(), stopped.len(), original)
        });
        let prompts = cases.each_ref().map(|(problem, ..)| problem.body.clone());
        if let Some(baseline) = &baseline {
            assert_eq!(baseline, &prompts);
        } else {
            baseline = Some(prompts);
        }
        let variants = [0, 1].map(|i| {
            [prefixes::Variant {
                id: id(i as u32 + 1),
                sources: &cases[i].1,
            }]
        });
        let recipes = [0, 1].map(|i| {
            let (problem, sources, json, rendered, stopped, _) = &cases[i];
            guard_recipe(
                problem,
                &variants[i],
                &[Span {
                    source: sources[0],
                    range: 0..*json,
                    join: "",
                }],
                Render::Dialogue {
                    bytes: *rendered,
                    form: ChatForm::Whole,
                    close_thinking: true,
                },
                &[Span {
                    source: sources[0],
                    range: json + 1..json + 1 + stopped,
                    join: "",
                }],
            )
        });
        let pins = [0, 1].map(|i| supplied_suite(&cases[i].0, &variants[i], &recipes[i]));
        for (i, pin) in pins.iter().enumerate() {
            let unlimited = prefixes::Budget {
                bytes: usize::MAX,
                ids: usize::MAX,
                visits: usize::MAX,
                retained: usize::MAX,
            };
            let compare = |mut budget| {
                let mut compared = SuiteComparisons::default();
                let result = prefixes::compare(
                    t,
                    &objects,
                    &pin.wire,
                    pin.review,
                    &mut budget,
                    &mut compared,
                );
                (result, budget, compared)
            };
            let (result, mut remaining, compared) = compare(unlimited);
            result.unwrap();
            assert!(
                compared
                    .streams
                    .iter()
                    .all(|stream| stream.shingle_ids().is_empty())
            );
            for span in compared.spans.iter().filter(|span| !span.fixed) {
                assert!(t.encode(&cases[i].5[span.bytes.clone()]).unwrap().len() < 13);
            }
            if layout == 2 && i == 0 {
                type Meter = fn(&mut prefixes::Budget) -> &mut usize;
                let meters: [(&str, Meter); 4] = [
                    ("suite visits", |b| &mut b.visits),
                    ("suite bytes", |b| &mut b.bytes),
                    ("suite IDs", |b| &mut b.ids),
                    ("suite retained bytes", |b| &mut b.retained),
                ];
                for (resource, meter) in meters {
                    let limit = usize::MAX - *meter(&mut remaining);
                    for allowance in [limit - 1, limit, limit + 1] {
                        let mut budget = unlimited;
                        *meter(&mut budget) = allowance;
                        let (result, _, output) = compare(budget);
                        if allowance < limit {
                            assert!(
                                matches!(result, Err(prefixes::Failure { cause: Error::Limit(name), .. }) if name == resource)
                            );
                        } else {
                            result.unwrap();
                            assert_eq!(output.spans.len(), compared.spans.len());
                            for (actual, expected) in output.spans.iter().zip(&compared.spans) {
                                assert_eq!(
                                    (actual.source, &actual.bytes, actual.fixed),
                                    (expected.source, &expected.bytes, expected.fixed),
                                );
                            }
                        }
                    }
                    println!("Typed argument {resource} {limit}: refusal, pass, pass");
                }
            }
        }
        let rows = [0, 1].map(|i| CatalogRecord {
            candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
            ..typed(Proposed, i as u32 + 1, &cases[i].1)
        });
        let origins = [evidence(Proposed, id(1)), evidence(Proposed, id(2))];
        let mut data = input(&objects, &rows, vec![], &[], &origins);
        data.catalog.suites = &pins;
        assert_eq!(
            tools
                .run(data, BUDGET)
                .unwrap()
                .catalog()
                .problems(pins.to_vec(), LIMITS)
                .unwrap()
                .len(),
            2
        );
    }
}

#[test]
fn escaped_argument_value_keeps_source_only_copy() {
    use prefixes::{ChatForm, Render, Span};

    let tools = coverage_tools();
    let t = &tools.tokenizer;
    let value = r#"Record "north gate" before opening the two doors and then mark "all clear" on the left side of the final sheet."#;
    let raw = serde_json::json!({"note": value}).to_string();
    let json = serde_json::json!({
        "messages":[
            {"role":"user","content":"Save this note."},
            {"role":"assistant","tool_calls":[{"name":"Save","arguments":raw}]}
        ],
        "add_generation_prompt":true
    })
    .to_string();
    let (rendered, ids) = t.render_and_encode_chat_json(json.as_bytes()).unwrap();
    let prompt = t.guard_prompt(&ids).unwrap();
    let answer = t.encode("Saved.").unwrap();
    let stopped = t
        .decode(&[answer.as_slice(), &[nacre_text::END_OF_TEXT]].concat())
        .unwrap();
    let original = format!("{json}\n{stopped}");
    let mut objects = Preimages::new();
    let sources = [verbatim(&mut objects, original.as_bytes())];
    let variants = [prefixes::Variant {
        id: id(1),
        sources: &sources,
    }];
    let problem = coverage_guard(17, &original, &sources, prompt.clone(), answer);
    let recipe = guard_recipe(
        &problem,
        &variants,
        &[Span {
            source: sources[0],
            range: 0..json.len(),
            join: "",
        }],
        Render::Dialogue {
            bytes: rendered.len(),
            form: ChatForm::Whole,
            close_thinking: true,
        },
        &[Span {
            source: sources[0],
            range: json.len() + 1..original.len(),
            join: "",
        }],
    );
    let pins = [supplied_suite(&problem, &variants, &recipe)];

    let escaped = serde_json::to_string(&serde_json::to_string(value).unwrap()).unwrap();
    let escaped = &escaped[3..escaped.len() - 3];
    assert!(json.contains(escaped));
    let ids = t.encode(escaped).unwrap();
    let (window, excerpt) = ids
        .windows(13)
        .find_map(|window| {
            let excerpt = t.decode(window).unwrap();
            (excerpt.contains(r#"\\\""#) && t.encode(&excerpt).unwrap() == window)
                .then_some((window, excerpt))
        })
        .unwrap();
    assert!(!rendered.contains(&excerpt));
    assert!(!prompt.windows(13).any(|ids| ids == window));
    check_original_probes(
        &tools,
        &objects,
        &pins,
        &[
            (&excerpt, &[], Some(FamilyBlock::FamilyOverlap)),
            (
                "Independent training record.",
                window,
                Some(FamilyBlock::FamilyOverlap),
            ),
            (&original, &[], Some(FamilyBlock::ExactCopyCheck)),
        ],
    );
}

#[test]
fn typed_absence_is_fixed_in_both_source_layouts() {
    use prefixes::{ChatForm, Render, Span, SuiteComparisons, Variant};
    let tools = coverage_tools();
    let t = &tools.tokenizer;
    for n in [12, 13, 14] {
        let mut baseline = [Vec::new(), Vec::new()];
        for (field, column, literal) in [
            ("reasoning_content", false, "null"),
            ("reasoning_content", true, "null"),
            ("tool_calls", true, "null"),
            ("reasoning_content", true, "\"null\""),
            ("reply item", false, "null"),
            ("reply item", true, "null"),
            ("reply type", true, "null"),
            ("reply ID", true, "null"),
        ] {
            let mut objects = Preimages::new();
            let mut cases = Vec::new();
            let mut proof = vec![];
            let reply = field.starts_with("reply ");
            for (i, (q, a)) in [
                (
                    [
                        "one", "two", "three", "four", "five", "six", "seven", "eight", "nine",
                        "ten", "eleven", "twelve", "thirteen", "fourteen", "fifteen",
                    ],
                    [
                        "uno", "dos", "tres", "cuatro", "cinco", "seis", "siete", "ocho", "nueve",
                        "diez", "once", "doce", "trece", "catorce", "quince",
                    ],
                ),
                (
                    [
                        "Hydrogen",
                        "Helium",
                        "Lithium",
                        "Beryllium",
                        "Boron",
                        "Carbon",
                        "Nitrogen",
                        "Oxygen",
                        "Fluorine",
                        "Neon",
                        "Sodium",
                        "Magnesium",
                        "Aluminum",
                        "Silicon",
                        "Phosphorus",
                    ],
                    [
                        "H", "He", "Li", "Be", "B", "C", "N", "O", "F", "Ne", "Na", "Mg", "Al",
                        "Si", "P",
                    ],
                ),
            ]
            .into_iter()
            .enumerate()
            {
                let mut messages = Vec::new();
                if reply {
                    let calls: Vec<_> = (0..n)
                        .map(|j| {
                            serde_json::json!({
                                "id": j.to_string(), "name": q[j], "arguments": "{}"
                            })
                        })
                        .collect();
                    messages.push(serde_json::json!({"role":"assistant","tool_calls":calls}));
                    for j in (0..n).rev() {
                        let content = match field {
                            "reply item" => serde_json::json!([a[j], null]),
                            "reply type" => serde_json::json!([a[j], {"type":null}]),
                            "reply ID" => serde_json::json!([a[j]]),
                            _ => unreachable!(),
                        };
                        let mut message = serde_json::json!({
                            "role":"tool","id":j.to_string(),"content":content
                        });
                        if field == "reply ID" {
                            message["tool_call_id"] = serde_json::Value::Null;
                        }
                        messages.push(message);
                    }
                } else {
                    for j in 0..n {
                        messages.push(serde_json::json!({"role":"user","content":q[j]}));
                        let value: serde_json::Value = serde_json::from_str(literal).unwrap();
                        messages.push(serde_json::json!({
                            "role":"assistant","content":a[j],(field):value
                        }));
                    }
                }
                messages.push(serde_json::json!({"role":"user","content":q[n]}));
                let json = serde_json::json!({"messages":messages,"add_generation_prompt":true})
                    .to_string();
                let (s, ids) = t.render_and_encode_chat_json(json.as_bytes()).unwrap();
                if reply {
                    let first = format!("<tool_response>{}</tool_response>", a[0]);
                    let last = format!("<tool_response>{}</tool_response>", a[n - 1]);
                    assert!(s.find(&first).unwrap() < s.find(&last).unwrap());
                }
                let prompt = t.guard_prompt(&ids).unwrap();
                let answer = t.encode(a[n]).unwrap();
                let stop = t.decode(&[nacre_text::END_OF_TEXT]).unwrap();
                let mut raw = String::new();
                let mut ranges = vec![];
                let mut slots = vec![];
                let token = "null";
                let positions: Vec<_> = json.match_indices(token).map(|p| p.0).collect();
                assert_eq!(positions.len(), n);
                if column {
                    raw.push_str(&token.repeat(n));
                    let mut at = 0;
                    for (j, p) in positions.into_iter().enumerate() {
                        let start = raw.len();
                        raw.push_str(&json[at..p]);
                        ranges.push(start..raw.len());
                        slots.push(j * 4..j * 4 + 4);
                        ranges.push(slots[j].clone());
                        at = p + 4;
                    }
                    let start = raw.len();
                    raw.push_str(&json[at..]);
                    ranges.push(start..raw.len());
                } else {
                    raw.push_str(&json);
                    ranges.push(0..raw.len());
                    slots.extend(positions.into_iter().map(|p| p..p + 4));
                }
                let end = raw.len();
                raw.push_str(a[n]);
                raw.push_str(&stop);
                let source = [verbatim(&mut objects, raw.as_bytes())];
                let p = coverage_guard(17, &raw, &source, prompt, answer);
                if literal == "null" {
                    let bodies = &mut baseline[usize::from(reply)];
                    if !column {
                        bodies.push(p.body.clone());
                    } else {
                        assert_eq!(bodies[i], p.body);
                    }
                }
                prefixes::stage_one(t, &p).unwrap();
                let vars = [Variant {
                    id: id(1 + i as u32),
                    sources: &source,
                }];
                let part = |range| Span {
                    source: source[0],
                    range,
                    join: "",
                };
                let parts: Vec<_> = ranges.into_iter().map(part).collect();
                let recipe = guard_recipe(
                    &p,
                    &vars,
                    &parts,
                    Render::Dialogue {
                        bytes: s.len(),
                        form: ChatForm::Whole,
                        close_thinking: true,
                    },
                    &[part(end..raw.len())],
                );
                let pin = supplied_suite(&p, &vars, &recipe);
                let mut c = SuiteComparisons::default();
                let mut b = prefixes::Budget {
                    bytes: usize::MAX,
                    ids: usize::MAX,
                    visits: usize::MAX,
                    retained: usize::MAX,
                };
                prefixes::compare(t, &objects, &pin.wire, pin.review, &mut b, &mut c).unwrap();
                assert!(c.streams.iter().all(|e| e.shingle_ids().is_empty()));
                let mut mask = vec![None; raw.len()];
                for span in c.spans {
                    for j in span.bytes {
                        assert!(mask[j].replace(span.fixed).is_none());
                    }
                }
                assert!(mask.iter().all(Option::is_some));
                let fixed = slots
                    .iter()
                    .filter(|r| mask[(*r).clone()].iter().all(|v| *v == Some(true)))
                    .count();
                let runs = mask
                    .split(|v| *v == Some(true))
                    .scan(0usize, |at, run| {
                        let off = *at;
                        *at += run.len() + 1;
                        Some((off, run.len()))
                    })
                    .filter(|(_, l)| *l >= 13)
                    .map(|(off, l)| t.encode(&raw[off..off + l]).unwrap())
                    .filter(|v| v.len() >= 13)
                    .collect::<Vec<_>>();
                if reply && i == 0 {
                    let excerpt = token.repeat(n);
                    let ids = t.encode(&excerpt).unwrap();
                    assert_eq!(ids.len(), n);
                    check_original_probes(
                        &tools,
                        &objects,
                        &[pin],
                        &[
                            (&excerpt, &[], None),
                            ("Independent training record.", &ids, None),
                            (&raw, &[], Some(FamilyBlock::ExactCopyCheck)),
                        ],
                    );
                }
                proof.push((fixed, runs));
                cases.push((p, source, recipe));
            }
            let variants = [0, 1].map(|i| {
                [Variant {
                    id: id(1 + i as u32),
                    sources: &cases[i].1,
                }]
            });
            let pins = [0, 1].map(|i| supplied_suite(&cases[i].0, &variants[i], &cases[i].2));
            let rows = [0, 1].map(|i| CatalogRecord {
                candidate: Some(FamilyCandidate::Behavior { kind: 17 }),
                ..typed(Proposed, i as u32 + 1, &cases[i].1)
            });
            let ev = [evidence(Proposed, id(1)), evidence(Proposed, id(2))];
            for i in [0, 1] {
                let mut one = input(&objects, &rows[i..i + 1], vec![], &[], &ev[i..i + 1]);
                one.catalog.suites = &pins[i..i + 1];
                tools.run(one, BUDGET).unwrap();
            }
            let mut data = input(&objects, &rows, vec![], &[], &ev);
            data.catalog.suites = &pins;
            let mut events = vec![];
            let res = review_catalog(
                data.catalog,
                t,
                BUDGET.catalog,
                &mut tools
                    .scratch
                    .file(&format!("null-{n}-{column}-{field}-{}", literal.len())),
                &mut tools.scratch.disk(u64::MAX),
                |_, _, why| {
                    events.push(why);
                    Ok(())
                },
            )
            .map(|_| ());
            assert_eq!(proof[0], proof[1]);
            let (fixed, runs) = &proof[0];
            for v in runs {
                assert_eq!(t.decode(v).unwrap(), "null".repeat(n));
            }
            if literal == "null" {
                assert_eq!((*fixed, runs.len()), (n, 0));
                assert!(events.is_empty());
                res.unwrap();
            } else {
                // A quoted value is authored text and still joins at the threshold.
                assert_eq!(*fixed, 0);
                assert_eq!(res.is_err(), n >= 13);
                assert_eq!(events.is_empty(), n < 13);
            }
        }
    }
}

#[test]
fn dialogue_definition_keeps_original_decimal_spelling() {
    use prefixes::{ChatForm, Render, Span, SuiteComparisons, Variant};
    let tools = coverage_tools();
    let t = &tools.tokenizer;
    let decimal = "0.7618253071954682465180369746507283138473652006829135402376459104832";
    let tok = t.encode(decimal).unwrap();
    let window = &tok[tok.len() - 13..];
    let excerpt = t.decode(window).unwrap();
    assert_eq!(t.encode(&excerpt).unwrap(), window);
    for (field, position, hidden) in [
        ("additionalProperties", "parameters", false),
        ("minimum", "parameters", false),
        ("additionalProperties", "parameters", true),
        ("minimum", "parameters", true),
        ("strict", "function", false),
        ("strict", "function", true),
    ] {
        let q = if hidden {
            "Is the archive empty? Reply yes or no."
        } else {
            "Is the numeric value in this tool definition a Boolean? Reply yes or no."
        };
        let raw=r#"{"messages":[{"role":"user","content":"QUESTION"}],"tools":[{"type":"function","function":{"name":"Sample","defer_loading":HIDE,"POSITION":{"FIELD":DECIMAL}}}],"add_generation_prompt":true}"#
            .replace("QUESTION",q).replace("HIDE",if hidden{"true"}else{"false"})
            .replace("POSITION",position).replace("FIELD",field).replace("DECIMAL",decimal);
        let (rendered, ids) = t.render_and_encode_chat_json(raw.as_bytes()).unwrap();
        let prompt = t.guard_prompt(&ids).unwrap();
        let shown = rendered.contains(&format!(r#""{field}": 0.761825"#));
        assert_eq!(shown, !hidden);
        assert!(raw.contains(&excerpt) && !rendered.contains(&excerpt));
        assert!(!prompt.windows(13).any(|s| s == window));
        let answer = t.encode("No").unwrap();
        let original = format!("{raw}No{}", t.decode(&[nacre_text::END_OF_TEXT]).unwrap());
        let mut objects = Preimages::new();
        let sources = [verbatim(&mut objects, original.as_bytes())];
        let vars = [Variant {
            id: id(1),
            sources: &sources,
        }];
        let p = coverage_guard(17, &original, &sources, prompt, answer);
        prefixes::stage_one(t, &p).unwrap();
        let part = |range| Span {
            source: sources[0],
            range,
            join: "",
        };
        let recipe = guard_recipe(
            &p,
            &vars,
            &[part(0..raw.len())],
            Render::Dialogue {
                bytes: rendered.len(),
                form: ChatForm::Whole,
                close_thinking: true,
            },
            &[part(raw.len()..original.len())],
        );
        let pins = [supplied_suite(&p, &vars, &recipe)];
        let mut c = SuiteComparisons::default();
        let mut b = prefixes::Budget {
            bytes: usize::MAX,
            ids: usize::MAX,
            visits: usize::MAX,
            retained: usize::MAX,
        };
        prefixes::compare(t, &objects, &pins[0].wire, pins[0].review, &mut b, &mut c).unwrap();
        assert!(
            !c.streams
                .iter()
                .any(|e| e.shingle_ids().windows(13).any(|s| s == window))
        );
        let start = raw.find(decimal).unwrap();
        let mut covered = [None; 69];
        for span in c.spans {
            for j in span.bytes.start.max(start)..span.bytes.end.min(start + decimal.len()) {
                assert!(covered[j - start].replace(span.fixed).is_none());
            }
        }
        assert_eq!(
            covered,
            [Some(false); 69],
            "{position}.{field}, deferred={hidden}"
        );
        check_original_probes(
            &tools,
            &objects,
            &pins,
            &[
                (&excerpt, &[], Some(FamilyBlock::FamilyOverlap)),
                (
                    "Independent training record.",
                    window,
                    Some(FamilyBlock::FamilyOverlap),
                ),
                (&original, &[], Some(FamilyBlock::ExactCopyCheck)),
            ],
        );
    }
}

#[test]
fn dialogue_keeps_a_source_digit_used_in_open_metadata() {
    use prefixes::{ChatForm, Render, Span, SuiteComparisons, Variant};
    let tools = coverage_tools();
    let t = &tools.tokenizer;
    let note = "In the last review the number of functions that passed the strict checks was 7";
    let tok = t.encode(note).unwrap();
    let window = &tok[tok.len() - 13..];
    let excerpt = t.decode(window).unwrap();
    assert!(note.ends_with(&excerpt));
    assert_eq!(t.encode(&excerpt).unwrap(), window);
    for key in ["strict", "strictCount"] {
        let json=r#"{"messages":[{"role":"user","content":"How many functions passed the strict checks? Reply with the number."}],"tools":[{"type":"function","function":{"name":"Review","description":"Audit counts by entity and check level","parameters":{"type":"object"},"function":{"KEY":7,"lenient":11}}}],"add_generation_prompt":true}"#.replace("KEY",key);
        let (rendered, ids) = t.render_and_encode_chat_json(json.as_bytes()).unwrap();
        assert!(rendered.contains(&format!("\"{key}\": 7")));
        let prompt = t.guard_prompt(&ids).unwrap();
        assert!(!prompt.windows(13).any(|s| s == window));
        let (left, right) = json.split_once('7').unwrap();
        let digit = note.len() - 1;
        let begin = note.len() + 1;
        let mid = begin + left.len();
        let end = mid + right.len();
        let original = format!(
            "{note}\n{left}{right}7{}",
            t.decode(&[nacre_text::END_OF_TEXT]).unwrap()
        );
        let mut objects = Preimages::new();
        let sources = [verbatim(&mut objects, original.as_bytes())];
        let vars = [Variant {
            id: id(1),
            sources: &sources,
        }];
        let p = coverage_guard(17, &original, &sources, prompt, t.encode("7").unwrap());
        prefixes::stage_one(t, &p).unwrap();
        let part = |range| Span {
            source: sources[0],
            range,
            join: "",
        };
        let recipe = guard_recipe(
            &p,
            &vars,
            &[part(begin..mid), part(digit..digit + 1), part(mid..end)],
            Render::Dialogue {
                bytes: rendered.len(),
                form: ChatForm::Whole,
                close_thinking: true,
            },
            &[part(end..original.len())],
        );
        let pins = [supplied_suite(&p, &vars, &recipe)];
        let mut c = SuiteComparisons::default();
        let mut b = prefixes::Budget {
            bytes: usize::MAX,
            ids: usize::MAX,
            visits: usize::MAX,
            retained: usize::MAX,
        };
        prefixes::compare(t, &objects, &pins[0].wire, pins[0].review, &mut b, &mut c).unwrap();
        assert!(
            !c.streams
                .iter()
                .any(|e| e.shingle_ids().windows(13).any(|s| s == window))
        );
        let flags: Vec<_> = c
            .spans
            .iter()
            .filter(|s| s.bytes.contains(&digit))
            .map(|s| s.fixed)
            .collect();
        assert_eq!(flags, [false], "{key}");
        check_original_probes(
            &tools,
            &objects,
            &pins,
            &[
                (&excerpt, &[], Some(FamilyBlock::FamilyOverlap)),
                (
                    "Independent training record.",
                    window,
                    Some(FamilyBlock::FamilyOverlap),
                ),
                (&original, &[], Some(FamilyBlock::ExactCopyCheck)),
            ],
        );
    }
}
