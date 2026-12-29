#[path = "../src/audit.rs"]
mod audit;

use std::{
    fs,
    io::{self, Cursor, Read},
    path::PathBuf,
};

#[cfg(windows)]
use nacre_host::windows::files::{Directory, Name};
#[cfg(unix)]
use std::{
    fs::DirBuilder,
    os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
};

use audit::{
    Authority, CheckedPin, Checkpoint, Endpoint, Error, Family, FamilyStatus, FileLimits, Freeze,
    Limits, Meter, Pack, PackOpening, Plan, PlanInputs, PriorExposure, Review, SealedFile, Store,
    check_family_count, journal_end, randomness_commitment, record_size, roster_hasher,
    sealed_inventory_hasher, verify_file,
};
use nacre_codec::{Encode, Hash};
use nacre_exam::{DRAW_ROWS, QUOTAS};
use nacre_text::MAX_TOKENS;

const CUSTODIAN: Hash = [1; 32];
const REVIEWER: Hash = [2; 32];
const CONTRIBUTOR: Hash = [3; 32];
const AUTHORITY: Authority = Authority {
    custodian: CUSTODIAN,
    reviewer: REVIEWER,
};
const SECRET: Hash = [4; 32];
const INVENTORY: &[u8] = b"disposable opaque inventory";
const MIDPOINT: &[u8] = b"disposable midpoint pack";
const FINAL: &[u8] = b"disposable final pack";
const LONG: &[u8] = b"disposable long set";
const TOTAL: usize = 12_412;
const MIB: u64 = 1 << 20;
const LIMITS: Limits = Limits {
    journal_bytes: 8 * MIB,
    records: 64,
    indexed_families: 6 * TOTAL,
};
const METER: Meter = Meter {
    read: 8 * MIB,
    write: 8 * MIB,
    visits: 1_000_000,
    buffer: 8 * MIB,
};
const FILE: FileLimits = FileLimits {
    bytes: 3 * MIB,
    parts: 3,
};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let nonce = getrandom::u64().unwrap();
        let path =
            std::env::temp_dir().join(format!("nacre-audit-{}-{nonce:016x}", std::process::id()));
        #[cfg(unix)]
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        #[cfg(windows)]
        Directory::open(path.parent().unwrap())
            .unwrap()
            .create_private_child(&Name::native(path.file_name().unwrap()).unwrap())
            .unwrap();
        Self(path)
    }

    fn open(&self) -> Store {
        Store::open(&self.0, AUTHORITY, LIMITS, &mut meter()).unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn meter() -> Meter {
    METER
}

fn id(n: u32) -> Hash {
    let mut value = [0; 32];
    value[28..].copy_from_slice(&n.to_be_bytes());
    value
}

fn invalid<T>(got: Result<T, Error>, reason: &'static str) {
    match got {
        Err(Error::Invalid(actual)) => assert_eq!(actual, reason),
        Err(error) => panic!("expected invalid {reason}, got {error}"),
        Ok(_) => panic!("accepted {reason}"),
    }
}

fn limit<T>(got: Result<T, Error>, name: &'static str) {
    assert!(
        matches!(got, Err(Error::Limit(resource)) if resource == name),
        "{name}"
    );
}

fn sealed(bytes: &[u8]) -> SealedFile {
    let mut hash = sealed_inventory_hasher();
    hash.update(bytes);
    SealedFile {
        digest: *hash.finalize().as_bytes(),
        bytes: bytes.len() as u64,
        parts: (bytes.len() as u64).div_ceil(MIB),
    }
}

fn roster(offset: u32, increment: Option<Pack>) -> Vec<Family> {
    roster_with_extras(offset, usize::from(increment.is_some()))
}

fn roster_with_extras(offset: u32, extras: usize) -> Vec<Family> {
    let mut rows = Vec::new();
    for index in 0..(8 + extras) {
        let panel = index + usize::from(index >= 9);
        for (kind, quota) in QUOTAS.into_iter().enumerate() {
            for _ in 0..quota {
                rows.push(Family {
                    component: id(offset + rows.len() as u32 + 1),
                    panel,
                    kind: kind as u8,
                    ids: 0,
                });
            }
        }
    }
    for _ in 0..60 {
        rows.push(Family {
            component: id(offset + rows.len() as u32 + 1),
            panel: 9,
            kind: 0,
            ids: MAX_TOKENS as u32,
        });
    }
    assert_eq!(rows.len(), TOTAL + extras * DRAW_ROWS);
    rows
}

fn plan_and_review<'a>(
    run: u32,
    increment: Option<Pack>,
    rows: &[Family],
    blocked: &'a [Hash],
    exposure: PriorExposure,
    inventory: SealedFile,
) -> (Plan<'a>, Review<'a>) {
    let panels: &[Pack] = match increment {
        None => &[],
        Some(Pack::Midpoint) => &[Pack::Midpoint],
        Some(Pack::Final) => &[Pack::Final],
    };
    plan_with_extras(run, panels, rows, blocked, exposure, inventory)
}

fn plan_with_extras<'a>(
    run: u32,
    extra_panels: &'a [Pack],
    rows: &[Family],
    blocked: &'a [Hash],
    exposure: PriorExposure,
    inventory: SealedFile,
) -> (Plan<'a>, Review<'a>) {
    let mut hash = roster_hasher();
    for row in rows {
        row.update_roster(extra_panels.len() >= 2, &mut hash);
    }
    let mut review = Review {
        reviewer: REVIEWER,
        expected_plan: [0; 32],
        inventory_revision: id(100),
        access_evidence: id(101),
        roster: *hash.finalize().as_bytes(),
        participants: &[CONTRIBUTOR],
        blocked_components: blocked,
        prior_exposure: exposure,
    };
    let run = id(run);
    let inputs = PlanInputs {
        run,
        inventory,
        midpoint: sealed(MIDPOINT),
        final_pack: sealed(FINAL),
        final_long: sealed(LONG),
        inventory_revision: review.inventory_revision,
        split_review: review.reference(&mut meter()).unwrap(),
        scoring_version: id(103),
        draw_procedure: id(104),
        randomness: randomness_commitment(run, &SECRET),
        budget: id(106),
        analysis: id(107),
        endpoint_plan: id(108),
    };
    let plan = Plan {
        inputs,
        extra_panels,
    };
    review.expected_plan = plan.digest();
    (plan, review)
}

fn specimen(rows: &[Family]) -> (Plan<'static>, Review<'static>) {
    plan_and_review(
        150,
        None,
        rows,
        &[CUSTODIAN],
        PriorExposure::Uncertain,
        sealed(INVENTORY),
    )
}

fn freeze(
    store: &mut Store,
    age: u64,
    plan: Plan<'_>,
    review: Option<&Review<'_>>,
    families: &[Family],
    budget: &mut Meter,
) -> Result<Hash, Error> {
    freeze_files(
        store,
        age,
        plan,
        review,
        families,
        budget,
        [INVENTORY, MIDPOINT, FINAL, LONG],
    )
}

const ALTERNATE_FILES: [&[u8]; 4] = [b"new inventory", b"new midpoint", b"new final", b"new long"];

fn set_files(plan: &mut Plan<'_>, review: &mut Review<'_>, files: [&[u8]; 4]) {
    [
        plan.inputs.inventory,
        plan.inputs.midpoint,
        plan.inputs.final_pack,
        plan.inputs.final_long,
    ] = files.map(sealed);
    review.expected_plan = plan.digest();
}

fn freeze_files(
    store: &mut Store,
    age: u64,
    plan: Plan<'_>,
    review: Option<&Review<'_>>,
    families: &[Family],
    budget: &mut Meter,
    files: [&[u8]; 4],
) -> Result<Hash, Error> {
    let [mut inventory, mut midpoint, mut final_pack, mut long] = files;
    store.freeze(
        CUSTODIAN,
        age,
        Freeze {
            plan,
            review,
            packs: 2,
            families,
            encrypted_files: [&mut inventory, &mut midpoint, &mut final_pack, &mut long],
            inventory_limits: FILE,
        },
        budget,
    )
}

fn endpoint(checkpoint: Checkpoint) -> CheckedPin {
    let height = match checkpoint {
        Checkpoint::Genesis => 0,
        Checkpoint::Midpoint => 1008,
        Checkpoint::Final => 2016,
    };
    CheckedPin {
        height,
        checked_tip: if height == 0 { 0 } else { height + 24 },
        endpoint: Endpoint {
            chain_model: id(200 + height as u32),
            controls: id(201 + height as u32),
        },
        evidence: id(202 + height as u32),
    }
}

fn pin(
    store: &mut Store,
    plan: Plan<'_>,
    checkpoint: Checkpoint,
    checked: CheckedPin,
) -> Result<(), Error> {
    store.lock_endpoint(
        REVIEWER,
        plan.inputs.run,
        plan.digest(),
        checkpoint,
        checked,
        &mut meter(),
    )
}

fn start(store: &mut Store, plan: Plan) {
    pin(
        store,
        plan,
        Checkpoint::Genesis,
        endpoint(Checkpoint::Genesis),
    )
    .unwrap();
    store
        .release_genesis(CUSTODIAN, plan.inputs.run, 0, &mut meter())
        .unwrap();
}

fn family_status(store: &Store, row: Family, expected: [bool; 4]) {
    let [reserved, used, exposed, retired] = expected;
    assert_eq!(
        store
            .family_status(CUSTODIAN, row.component, &mut meter())
            .unwrap(),
        Some(FamilyStatus {
            reserved,
            used,
            exposed,
            retired
        })
    );
}

fn lock_order_and_restart() {
    let scratch = Scratch::new();
    let rows = roster(0, None);
    let (plan, review) = specimen(&rows);
    let run = plan.inputs.run;
    let genesis = endpoint(Checkpoint::Genesis);
    let midpoint = endpoint(Checkpoint::Midpoint);
    let final_pin = endpoint(Checkpoint::Final);
    let mid = [genesis.endpoint, midpoint.endpoint];
    let last = [genesis.endpoint, midpoint.endpoint, final_pin.endpoint];

    let mut store = scratch.open();
    assert_eq!(
        store
            .family_status(CUSTODIAN, rows[0].component, &mut meter())
            .unwrap(),
        None
    );
    invalid(
        store.release_genesis(CUSTODIAN, run, 0, &mut meter()),
        "unknown audit run",
    );
    for _ in 0..2 {
        assert!(matches!(
            Store::open(&scratch.0, AUTHORITY, LIMITS, &mut meter()),
            Err(Error::Busy)
        ));
    }
    invalid(
        freeze(&mut store, 1, plan, Some(&review), &rows, &mut meter()),
        "audit plan must freeze before genesis release",
    );
    invalid(
        freeze(&mut store, 0, plan, None, &rows, &mut meter()),
        "missing independent reviewer",
    );
    assert_eq!(
        freeze(&mut store, 0, plan, Some(&review), &rows, &mut meter()).unwrap(),
        plan.digest()
    );
    drop(store);

    let mut store = scratch.open();
    family_status(&store, rows[0], [true, false, false, false]);
    family_status(&store, rows[TOTAL - 1], [true, false, false, false]);
    assert_eq!(
        store.prior_exposure(REVIEWER, run, &mut meter()).unwrap(),
        PriorExposure::Uncertain
    );
    assert!(matches!(
        store.prior_exposure(CONTRIBUTOR, run, &mut meter()),
        Err(Error::Denied)
    ));
    for component in [rows[0].component, id(u32::MAX)] {
        assert!(matches!(
            store.family_status(CONTRIBUTOR, component, &mut meter()),
            Err(Error::Denied)
        ));
    }
    assert!(matches!(
        store.open_pack(
            CONTRIBUTOR,
            run,
            Pack::Midpoint,
            &mid,
            &SECRET,
            &mut meter()
        ),
        Err(Error::Denied)
    ));
    invalid(
        store.release_genesis(CUSTODIAN, run, 0, &mut meter()),
        "audit release or pack transition",
    );
    invalid(
        pin(&mut store, plan, Checkpoint::Midpoint, midpoint),
        "endpoint lock order or replacement",
    );
    invalid(
        pin(
            &mut store,
            plan,
            Checkpoint::Genesis,
            CheckedPin {
                height: 1,
                ..genesis
            },
        ),
        "checked endpoint evidence",
    );
    invalid(
        pin(
            &mut store,
            plan,
            Checkpoint::Genesis,
            CheckedPin {
                checked_tip: 1,
                ..genesis
            },
        ),
        "genesis endpoint age",
    );
    assert!(matches!(
        store.lock_endpoint(
            CUSTODIAN,
            run,
            plan.digest(),
            Checkpoint::Genesis,
            genesis,
            &mut meter()
        ),
        Err(Error::Denied)
    ));
    invalid(
        store.lock_endpoint(
            REVIEWER,
            run,
            id(998),
            Checkpoint::Genesis,
            genesis,
            &mut meter(),
        ),
        "endpoint lock plan",
    );
    invalid(
        store.release_genesis(CUSTODIAN, run, 1, &mut meter()),
        "genesis release age",
    );
    start(&mut store, plan);
    pin(&mut store, plan, Checkpoint::Genesis, genesis).unwrap();
    let altered = CheckedPin {
        endpoint: Endpoint {
            chain_model: id(999),
            ..genesis.endpoint
        },
        ..genesis
    };
    invalid(
        pin(&mut store, plan, Checkpoint::Genesis, altered),
        "endpoint lock order or replacement",
    );
    invalid(
        store.results(REVIEWER, run, &mut meter()),
        "audit results still sealed",
    );
    invalid(
        store.review_opening(REVIEWER, run, Pack::Final, &SECRET, &mut meter()),
        "audit pack still sealed",
    );
    invalid(
        store.open_pack(CUSTODIAN, run, Pack::Midpoint, &mid, &SECRET, &mut meter()),
        "missing independently locked endpoint",
    );
    invalid(
        pin(&mut store, plan, Checkpoint::Final, final_pin),
        "endpoint lock order or replacement",
    );

    for checkpoint in [Checkpoint::Midpoint, Checkpoint::Final] {
        let checked = endpoint(checkpoint);
        for height in [checked.height - 1, checked.height + 1] {
            invalid(
                pin(
                    &mut store,
                    plan,
                    checkpoint,
                    CheckedPin { height, ..checked },
                ),
                "checked endpoint evidence",
            );
        }
        for tip in [checked.height - 1, checked.checked_tip - 1] {
            invalid(
                pin(
                    &mut store,
                    plan,
                    checkpoint,
                    CheckedPin {
                        checked_tip: tip,
                        ..checked
                    },
                ),
                "endpoint descendants",
            );
        }
        for checked_tip in [checked.checked_tip, checked.checked_tip + 1] {
            pin(
                &mut store,
                plan,
                checkpoint,
                CheckedPin {
                    checked_tip,
                    ..checked
                },
            )
            .unwrap();
        }
    }
    invalid(
        store.open_pack(CUSTODIAN, run, Pack::Final, &last, &SECRET, &mut meter()),
        "audit release or pack transition",
    );
    invalid(
        store.seal_result(CUSTODIAN, run, Pack::Midpoint, id(701), &mut meter()),
        "audit release or pack transition",
    );
    let mut changed = mid;
    changed[1].controls = id(996);
    for actual in [&mid[..1], &last[..], &changed[..]] {
        invalid(
            store.open_pack(
                CUSTODIAN,
                run,
                Pack::Midpoint,
                actual,
                &SECRET,
                &mut meter(),
            ),
            "audit endpoint differs from lock",
        );
    }
    invalid(
        store.open_pack(CUSTODIAN, run, Pack::Midpoint, &mid, &id(995), &mut meter()),
        "audit randomness opening",
    );
    assert_eq!(
        store
            .open_pack(CUSTODIAN, run, Pack::Midpoint, &mid, &SECRET, &mut meter())
            .unwrap(),
        PackOpening {
            primary: plan.inputs.midpoint,
            long: None
        }
    );
    drop(store);

    let mut store = scratch.open();
    family_status(&store, rows[0], [false, false, true, false]);
    assert_eq!(
        store
            .review_opening(REVIEWER, run, Pack::Midpoint, &SECRET, &mut meter())
            .unwrap(),
        PackOpening {
            primary: plan.inputs.midpoint,
            long: None
        }
    );
    invalid(
        store.review_opening(REVIEWER, run, Pack::Midpoint, &id(995), &mut meter()),
        "audit randomness opening",
    );
    assert!(matches!(
        store.review_opening(CONTRIBUTOR, run, Pack::Midpoint, &SECRET, &mut meter()),
        Err(Error::Denied)
    ));
    invalid(
        store.open_pack(CUSTODIAN, run, Pack::Midpoint, &mid, &SECRET, &mut meter()),
        "audit release or pack transition",
    );
    store
        .begin_scoring(CUSTODIAN, run, Pack::Midpoint, &mut meter())
        .unwrap();
    family_status(&store, rows[0], [false, true, true, false]);
    store
        .seal_result(CUSTODIAN, run, Pack::Midpoint, id(701), &mut meter())
        .unwrap();
    family_status(&store, rows[0], [false, true, true, true]);
    invalid(
        store.results(REVIEWER, run, &mut meter()),
        "audit results still sealed",
    );
    assert!(matches!(
        store.results(CONTRIBUTOR, run, &mut meter()),
        Err(Error::Denied)
    ));
    assert_eq!(
        store
            .open_pack(CUSTODIAN, run, Pack::Final, &last, &SECRET, &mut meter())
            .unwrap(),
        PackOpening {
            primary: plan.inputs.final_pack,
            long: Some(plan.inputs.final_long)
        }
    );
    store
        .begin_scoring(CUSTODIAN, run, Pack::Final, &mut meter())
        .unwrap();
    store
        .seal_result(CUSTODIAN, run, Pack::Final, id(702), &mut meter())
        .unwrap();
    drop(store);

    let mut store = scratch.open();
    family_status(&store, rows[0], [false, true, true, true]);
    family_status(&store, rows[TOTAL - 1], [false, true, true, true]);
    assert_eq!(
        store.results(REVIEWER, run, &mut meter()).unwrap(),
        [Some(id(701)), Some(id(702))]
    );
    assert!(matches!(
        store.results(CONTRIBUTOR, run, &mut meter()),
        Err(Error::Denied)
    ));
    assert!(matches!(
        store.results(CUSTODIAN, run, &mut meter()),
        Err(Error::Denied)
    ));
    let replacement = roster(50_000, None);
    let (other, approval) = plan_and_review(
        150,
        None,
        &replacement,
        &[],
        PriorExposure::NoKnownExposure,
        sealed(INVENTORY),
    );
    invalid(
        freeze(
            &mut store,
            0,
            other,
            Some(&approval),
            &replacement,
            &mut meter(),
        ),
        "run already has a frozen audit plan",
    );
}

fn aborted_opening_retires_families() {
    let scratch = Scratch::new();
    let rows = roster(0, Some(Pack::Midpoint));
    let (plan, review) = plan_and_review(
        151,
        Some(Pack::Midpoint),
        &rows,
        &[],
        PriorExposure::Uncertain,
        sealed(INVENTORY),
    );
    let mid = [
        endpoint(Checkpoint::Genesis).endpoint,
        endpoint(Checkpoint::Midpoint).endpoint,
    ];
    let increment = rows[8 * DRAW_ROWS];
    let last = *rows.last().unwrap();
    assert_eq!(increment.panel, 8);
    let mut store = scratch.open();
    freeze(&mut store, 0, plan, Some(&review), &rows, &mut meter()).unwrap();
    family_status(&store, increment, [true, false, false, false]);
    start(&mut store, plan);
    pin(
        &mut store,
        plan,
        Checkpoint::Midpoint,
        endpoint(Checkpoint::Midpoint),
    )
    .unwrap();
    store
        .open_pack(
            CUSTODIAN,
            plan.inputs.run,
            Pack::Midpoint,
            &mid,
            &SECRET,
            &mut meter(),
        )
        .unwrap();
    family_status(&store, increment, [false, false, true, false]);
    store
        .abort(CUSTODIAN, plan.inputs.run, Pack::Midpoint, &mut meter())
        .unwrap();
    store
        .abort(CUSTODIAN, plan.inputs.run, Pack::Final, &mut meter())
        .unwrap();
    drop(store);

    let mut store = scratch.open();
    family_status(&store, increment, [false, false, true, true]);
    family_status(&store, last, [false, false, false, true]);
    invalid(
        store.open_pack(
            CUSTODIAN,
            plan.inputs.run,
            Pack::Midpoint,
            &mid,
            &SECRET,
            &mut meter(),
        ),
        "audit release or pack transition",
    );
    invalid(
        store.results(REVIEWER, plan.inputs.run, &mut meter()),
        "audit results still sealed",
    );
    pin(
        &mut store,
        plan,
        Checkpoint::Final,
        endpoint(Checkpoint::Final),
    )
    .unwrap();
    assert_eq!(
        store
            .results(REVIEWER, plan.inputs.run, &mut meter())
            .unwrap(),
        [None, None]
    );

    // A different run and valid fresh review cannot make the same component fresh.
    let mut rest = roster(30_000, None);
    for prior in [increment.component, last.component] {
        rest[0].component = prior;
        let (next, review) = plan_and_review(
            152,
            None,
            &rest,
            &[],
            PriorExposure::NoKnownExposure,
            sealed(INVENTORY),
        );
        invalid(
            freeze(&mut store, 0, next, Some(&review), &rest, &mut meter()),
            "overlapping or unavailable audit component",
        );
        assert!(
            store
                .family_status(CUSTODIAN, rest[1].component, &mut meter())
                .unwrap()
                .is_none()
        );
    }
}

fn reviewed_plan_and_quotas() {
    let scratch = Scratch::new();
    let rows = roster(0, None);
    let (plan, mut review) = specimen(&rows);
    let mut store = scratch.open();
    for packs in 0..=3 {
        assert_eq!(check_family_count(packs, TOTAL, 0).is_ok(), packs == 2);
    }
    for increment in [None, Some(Pack::Midpoint), Some(Pack::Final)] {
        let planned = TOTAL + usize::from(increment.is_some()) * DRAW_ROWS;
        for total in [planned - 1, planned, planned + 1, usize::MAX] {
            assert_eq!(
                check_family_count(2, total, usize::from(increment.is_some())).is_ok(),
                total == planned
            );
        }
    }
    for altered in [
        Plan {
            inputs: PlanInputs {
                run: id(401),
                ..plan.inputs
            },
            ..plan
        },
        Plan {
            inputs: PlanInputs {
                inventory: sealed(b"different"),
                ..plan.inputs
            },
            ..plan
        },
        Plan {
            inputs: PlanInputs {
                midpoint: sealed(b"changed midpoint"),
                ..plan.inputs
            },
            ..plan
        },
        Plan {
            inputs: PlanInputs {
                final_pack: sealed(b"changed final"),
                ..plan.inputs
            },
            ..plan
        },
        Plan {
            inputs: PlanInputs {
                final_long: sealed(b"changed long"),
                ..plan.inputs
            },
            ..plan
        },
        Plan {
            inputs: PlanInputs {
                inventory_revision: id(402),
                ..plan.inputs
            },
            ..plan
        },
        Plan {
            inputs: PlanInputs {
                split_review: id(403),
                ..plan.inputs
            },
            ..plan
        },
        Plan {
            inputs: PlanInputs {
                scoring_version: id(404),
                ..plan.inputs
            },
            ..plan
        },
        Plan {
            inputs: PlanInputs {
                draw_procedure: id(405),
                ..plan.inputs
            },
            ..plan
        },
        Plan {
            inputs: PlanInputs {
                randomness: id(406),
                ..plan.inputs
            },
            ..plan
        },
        Plan {
            inputs: PlanInputs {
                budget: id(407),
                ..plan.inputs
            },
            ..plan
        },
        Plan {
            inputs: PlanInputs {
                analysis: id(408),
                ..plan.inputs
            },
            ..plan
        },
        Plan {
            inputs: PlanInputs {
                endpoint_plan: id(409),
                ..plan.inputs
            },
            ..plan
        },
        Plan {
            extra_panels: &[Pack::Final],
            ..plan
        },
    ] {
        invalid(
            freeze(&mut store, 0, altered, Some(&review), &rows, &mut meter()),
            "independent split review or prior exposure",
        );
    }
    review.reviewer = CONTRIBUTOR;
    invalid(
        freeze(&mut store, 0, plan, Some(&review), &rows, &mut meter()),
        "independent split review or prior exposure",
    );
    review.reviewer = REVIEWER;
    review.participants = &[REVIEWER, CONTRIBUTOR];
    let overlap_plan = Plan {
        inputs: PlanInputs {
            split_review: review.reference(&mut meter()).unwrap(),
            ..plan.inputs
        },
        ..plan
    };
    review.expected_plan = overlap_plan.digest();
    invalid(
        freeze(
            &mut store,
            0,
            overlap_plan,
            Some(&review),
            &rows,
            &mut meter(),
        ),
        "review and participant roles overlap",
    );
    review.participants = &[CONTRIBUTOR];
    review.expected_plan = plan.digest();
    review.access_evidence = [0; 32];
    invalid(
        freeze(&mut store, 0, plan, Some(&review), &rows, &mut meter()),
        "missing independent split evidence",
    );
    review.access_evidence = id(109);
    invalid(
        freeze(&mut store, 0, plan, Some(&review), &rows, &mut meter()),
        "independent split review or prior exposure",
    );

    let (known, proof) = plan_and_review(
        150,
        None,
        &rows,
        &[],
        PriorExposure::Known,
        sealed(INVENTORY),
    );
    invalid(
        freeze(&mut store, 0, known, Some(&proof), &rows, &mut meter()),
        "independent split review or prior exposure",
    );
    for index in [0, DRAW_ROWS, TOTAL - 1] {
        let blocked = [rows[index].component];
        let (plan, approval) = plan_and_review(
            150,
            None,
            &rows,
            &blocked,
            PriorExposure::Uncertain,
            sealed(INVENTORY),
        );
        invalid(
            freeze(&mut store, 0, plan, Some(&approval), &rows, &mut meter()),
            "overlapping or unavailable audit component",
        );
    }
    let (plan, proof) = specimen(&rows);
    let mut changed = rows.clone();
    changed[0].component[0] = 8;
    changed.rotate_left(1);
    invalid(
        freeze(&mut store, 0, plan, Some(&proof), &changed, &mut meter()),
        "audit roster differs from review",
    );
    changed.clone_from(&rows);
    changed[1].component = changed[0].component;
    invalid(
        freeze(&mut store, 0, plan, Some(&proof), &changed, &mut meter()),
        "overlapping or unavailable audit component",
    );

    // Keep the exact total and move one family across each per-kind quota,
    // exercising quota surplus and deficit without passing the total check.
    for panel in [0, 3, 4, 7] {
        let mut start = panel * DRAW_ROWS;
        for (kind, count) in QUOTAS.into_iter().enumerate() {
            let neighbor = (kind + 1) % QUOTAS.len();
            let neighbor_start =
                panel * DRAW_ROWS + QUOTAS[..neighbor].iter().sum::<u32>() as usize;
            for (index, replacement) in [(start, neighbor), (neighbor_start, kind)] {
                changed.clone_from(&rows);
                changed[index].kind = replacement as u8;
                invalid(
                    freeze(&mut store, 0, plan, Some(&proof), &changed, &mut meter()),
                    "excess audit quota",
                );
            }
            start += count as usize;
        }
    }
    for (from, to) in [(3, 4), (4, 3), (7, 8)] {
        changed.clone_from(&rows);
        for row in changed.iter_mut().filter(|row| row.panel == from) {
            row.panel = to;
        }
        invalid(
            freeze(&mut store, 0, plan, Some(&proof), &changed, &mut meter()),
            "excess audit quota",
        );
    }
    for (index, panel, ids) in [(TOTAL - 1, 0, 0), (0, 9, MAX_TOKENS as u32)] {
        changed.clone_from(&rows);
        changed[index].panel = panel;
        changed[index].ids = ids;
        invalid(
            freeze(&mut store, 0, plan, Some(&proof), &changed, &mut meter()),
            "excess audit quota",
        );
    }
    let t = MAX_TOKENS as u32;
    for ids in [t - 1, t, t + 1, 2 * t - 1, 2 * t, 2 * t + 1] {
        changed.clone_from(&rows);
        changed[TOTAL - 1].ids = ids;
        let valid = (t..=2 * t).contains(&ids);
        let (pinned, approval) = plan_and_review(
            500 + ids,
            None,
            &changed,
            &[],
            PriorExposure::Uncertain,
            sealed(INVENTORY),
        );
        let result = freeze(
            &mut Scratch::new().open(),
            0,
            pinned,
            Some(&approval),
            &changed,
            &mut meter(),
        );
        if valid {
            assert_eq!(result.unwrap(), pinned.digest());
        } else {
            invalid(result, "audit long document length or kind");
        }
    }

    let increment = roster(30_000, Some(Pack::Final));
    let (mut expanded, mut approval) = plan_and_review(
        151,
        Some(Pack::Final),
        &increment,
        &[],
        PriorExposure::Uncertain,
        sealed(INVENTORY),
    );
    set_files(&mut expanded, &mut approval, ALTERNATE_FILES);
    freeze_files(
        &mut store,
        0,
        expanded,
        Some(&approval),
        &increment,
        &mut meter(),
        ALTERNATE_FILES,
    )
    .unwrap();
    freeze(&mut store, 0, plan, Some(&proof), &rows, &mut meter()).unwrap();
    drop(store);
    family_status(
        &scratch.open(),
        increment[8 * DRAW_ROWS],
        [true, false, false, false],
    );
}

fn file_boundaries() {
    let file = sealed(INVENTORY);
    for bytes in [file.bytes - 1, file.bytes, file.bytes + 1] {
        let result = verify_file(
            SealedFile { bytes, ..file },
            &mut &INVENTORY[..],
            FILE,
            &mut meter(),
        );
        match bytes.cmp(&file.bytes) {
            std::cmp::Ordering::Less => invalid(result, "extra sealed inventory bytes"),
            std::cmp::Ordering::Equal => result.unwrap(),
            std::cmp::Ordering::Greater => invalid(result, "short sealed inventory"),
        }
    }
    for parts in [0, 1, 2] {
        let result = verify_file(
            SealedFile { parts, ..file },
            &mut &INVENTORY[..],
            FILE,
            &mut meter(),
        );
        if parts == 1 {
            result.unwrap();
        } else {
            invalid(result, "sealed inventory descriptor");
        }
    }
    for bytes in [
        0,
        1,
        2,
        MIB - 1,
        MIB,
        MIB + 1,
        2 * MIB - 1,
        2 * MIB,
        2 * MIB + 1,
    ] {
        let data = vec![0x92; bytes as usize];
        let file = sealed(&data);
        assert_eq!(
            file.parts,
            match bytes {
                0 => 0,
                1..=MIB => 1,
                n if n <= 2 * MIB => 2,
                _ => 3,
            }
        );
        let result = verify_file(file, &mut &data[..], FILE, &mut meter());
        if bytes == 0 {
            invalid(result, "sealed inventory descriptor");
            continue;
        }
        result.unwrap();
        for demand in [bytes - 1, bytes, bytes + 1] {
            let result = verify_file(
                file,
                &mut &data[..],
                FileLimits {
                    bytes: demand,
                    ..FILE
                },
                &mut meter(),
            );
            if demand < bytes {
                limit(result, "sealed inventory storage");
            } else {
                result.unwrap();
            }
        }
        for parts in [file.parts - 1, file.parts, file.parts + 1] {
            let result = verify_file(
                file,
                &mut &data[..],
                FileLimits { parts, ..FILE },
                &mut meter(),
            );
            if parts < file.parts {
                limit(result, "sealed inventory storage");
            } else {
                result.unwrap();
            }
        }
    }
    invalid(
        verify_file(
            SealedFile {
                digest: id(1),
                ..file
            },
            &mut &INVENTORY[..],
            FILE,
            &mut meter(),
        ),
        "sealed inventory digest",
    );
    let mut budget = meter();
    for _ in 0..3 {
        verify_file(file, &mut &INVENTORY[..], FILE, &mut budget).unwrap();
    }
    let demand = METER.read - budget.read;
    assert_eq!(demand, (file.bytes + 1) * 3);
    for read in [demand - 1, demand, demand + 1] {
        let mut budget = Meter { read, ..METER };
        for index in 0..3 {
            let mut input = Cursor::new(INVENTORY);
            let result = verify_file(file, &mut input, FILE, &mut budget);
            if read < demand && index == 2 {
                limit(result, "read");
                assert_eq!(input.position(), 0);
            } else {
                result.unwrap();
            }
        }
    }
    let mut empty = Cursor::new([]);
    limit(
        verify_file(
            SealedFile {
                digest: id(1),
                bytes: u64::MAX,
                parts: u64::MAX.div_ceil(MIB),
            },
            &mut empty,
            FileLimits {
                bytes: u64::MAX,
                parts: u64::MAX,
            },
            &mut meter(),
        ),
        "read",
    );
    assert_eq!(empty.position(), 0);
}

fn assert_empty_journal(dir: &Scratch) {
    let names: Vec<_> = fs::read_dir(&dir.0)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| {
            !cfg!(windows)
                || !matches!(
                    name.to_str(),
                    Some(".audit-lease" | ".publish-lease" | ".ack-redo" | ".record-stages")
                )
        })
        .collect();
    assert_eq!(names, [".ack"]);
}

fn storage_and_retry() {
    assert_eq!(journal_end(u64::MAX - 1, 1, u64::MAX).unwrap(), u64::MAX);
    limit(journal_end(u64::MAX, 1, u64::MAX), "journal bytes");
    limit(record_size(usize::MAX), "journal bytes");
    let rows = roster(0, None);
    let (plan, review) = specimen(&rows);
    let scratch = Scratch::new();
    let mut budget = meter();
    {
        let mut store = scratch.open();
        freeze(&mut store, 0, plan, Some(&review), &rows, &mut budget).unwrap();
    }
    let write = METER.write - budget.write;
    let visits = METER.visits - budget.visits;
    assert_eq!(visits, 3 * TOTAL as u64 + 11);
    let freeze_read = METER.read - budget.read;
    assert_eq!(
        freeze_read,
        [INVENTORY, MIDPOINT, FINAL, LONG]
            .iter()
            .map(|bytes| bytes.len() as u64 + 1)
            .sum::<u64>()
    );
    for read in [freeze_read - 1, freeze_read, freeze_read + 1] {
        let temp = Scratch::new();
        let mut budget = Meter { read, ..METER };
        let result = freeze(&mut temp.open(), 0, plan, Some(&review), &rows, &mut budget);
        if read < freeze_read {
            limit(result, "read");
            assert_eq!(budget.read, read);
            assert_empty_journal(&temp);
        } else {
            assert_eq!(result.unwrap(), plan.digest());
        }
    }
    let ack_bytes = fs::metadata(scratch.0.join(".ack")).unwrap().len();
    let record_bytes = fs::metadata(scratch.0.join("0000000000000001"))
        .unwrap()
        .len();
    assert_eq!(write, record_bytes + ack_bytes);

    for resource in [
        "journal bytes",
        "journal records",
        "indexed families",
        "write",
        "buffer",
        "visits",
    ] {
        let demand = match resource {
            "journal records" => 1,
            "indexed families" => TOTAL as u64,
            "visits" => visits,
            "buffer" => record_bytes,
            "journal bytes" => record_bytes + 2 * ack_bytes,
            _ => write,
        };
        for n in [demand - 1, demand, demand + 1] {
            let temp = Scratch::new();
            let mut storage = LIMITS;
            let mut budget = meter();
            match resource {
                "journal bytes" => storage.journal_bytes = n,
                "journal records" => storage.records = n,
                "indexed families" => storage.indexed_families = n as usize,
                "write" => budget.write = n,
                "buffer" => budget.buffer = n,
                "visits" => budget.visits = n,
                _ => unreachable!(),
            }
            let mut store = Store::open(&temp.0, AUTHORITY, storage, &mut meter()).unwrap();
            let result = freeze(&mut store, 0, plan, Some(&review), &rows, &mut budget);
            if n < demand {
                limit(result, resource);
                assert!(
                    store
                        .family_status(CUSTODIAN, rows[0].component, &mut meter())
                        .unwrap()
                        .is_none()
                );
                assert_empty_journal(&temp);
                drop(store);
                freeze(
                    &mut temp.open(),
                    0,
                    plan,
                    Some(&review),
                    &rows,
                    &mut meter(),
                )
                .unwrap();
            } else {
                assert_eq!(result.unwrap(), plan.digest());
            }
        }
    }
    let mut budget = meter();
    drop(Store::open(&scratch.0, AUTHORITY, LIMITS, &mut budget).unwrap());
    assert_eq!(METER.visits - budget.visits, 4 * TOTAL as u64 + 15);
    for (resource, demand) in [
        ("read", write),
        ("buffer", record_bytes),
        ("visits", METER.visits - budget.visits),
    ] {
        for n in [demand - 1, demand, demand + 1] {
            let budget = match resource {
                "read" => Meter { read: n, ..METER },
                "buffer" => Meter { buffer: n, ..METER },
                "visits" => Meter { visits: n, ..METER },
                _ => unreachable!(),
            };
            let result = Store::open(&scratch.0, AUTHORITY, LIMITS, &mut { budget });
            if n < demand {
                limit(result, resource);
            } else {
                family_status(&result.unwrap(), rows[0], [true, false, false, false]);
            }
        }
    }

    let wider = roster(30_000, Some(Pack::Final));
    let (mut next, mut approval) = plan_and_review(
        160,
        Some(Pack::Final),
        &wider,
        &[],
        PriorExposure::Uncertain,
        sealed(INVENTORY),
    );
    set_files(&mut next, &mut approval, ALTERNATE_FILES);
    let combined = TOTAL + wider.len();
    let mut store = Store::open(
        &scratch.0,
        AUTHORITY,
        Limits {
            indexed_families: combined - 1,
            ..LIMITS
        },
        &mut meter(),
    )
    .unwrap();
    limit(
        freeze_files(
            &mut store,
            0,
            next,
            Some(&approval),
            &wider,
            &mut meter(),
            ALTERNATE_FILES,
        ),
        "indexed families",
    );
    drop(store);
    let mut store = scratch.open();
    limit(
        freeze_files(
            &mut store,
            0,
            next,
            Some(&approval),
            &wider,
            &mut Meter {
                buffer: record_bytes,
                ..METER
            },
            ALTERNATE_FILES,
        ),
        "buffer",
    );
    freeze_files(
        &mut store,
        0,
        next,
        Some(&approval),
        &wider,
        &mut meter(),
        ALTERNATE_FILES,
    )
    .unwrap();
    drop(store);
    family_status(&scratch.open(), wider[0], [true, false, false, false]);

    struct InterruptedCopy(bool);
    impl Read for InterruptedCopy {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if std::mem::replace(&mut self.0, true) {
                return Err(io::Error::other("synthetic read failure"));
            }
            out[0] = INVENTORY[0];
            Ok(1)
        }
    }

    let fresh = Scratch::new();
    let mut store = fresh.open();
    let alias_plan = Plan {
        inputs: PlanInputs {
            final_long: plan.inputs.final_pack,
            ..plan.inputs
        },
        ..plan
    };
    invalid(
        freeze(
            &mut store,
            0,
            alias_plan,
            Some(&review),
            &rows,
            &mut meter(),
        ),
        "audit files must be distinct",
    );
    let mut wrong_long = LONG.to_vec();
    wrong_long[0] ^= 1;
    let request = Freeze {
        plan,
        review: Some(&review),
        packs: 2,
        families: &rows,
        encrypted_files: [
            &mut &INVENTORY[..],
            &mut &MIDPOINT[..],
            &mut &FINAL[..],
            &mut &wrong_long[..],
        ],
        inventory_limits: FILE,
    };
    invalid(
        store.freeze(CUSTODIAN, 0, request, &mut meter()),
        "sealed inventory digest",
    );
    assert_empty_journal(&fresh);
    let request = Freeze {
        plan,
        review: Some(&review),
        packs: 2,
        families: &rows,
        encrypted_files: [
            &mut InterruptedCopy(false),
            &mut &MIDPOINT[..],
            &mut &FINAL[..],
            &mut &LONG[..],
        ],
        inventory_limits: FILE,
    };
    assert!(matches!(
        store.freeze(CUSTODIAN, 0, request, &mut meter()),
        Err(Error::Io(_))
    ));
    assert_empty_journal(&fresh);
    // Simulate pre-rename interruption. The committed index is still empty.
    private_write(&fresh, ".pending", b"incomplete");
    assert!(matches!(
        freeze(&mut store, 0, plan, Some(&review), &rows, &mut meter()),
        Err(Error::Io(_))
    ));
    drop(store);
    let mut store = fresh.open();
    assert!(!fresh.0.join(".pending").exists());
    freeze(&mut store, 0, plan, Some(&review), &rows, &mut meter()).unwrap();
    start(&mut store, plan);
    drop(store);

    let first = fresh.0.join("0000000000000001");
    let mut bytes = fs::read(&first).unwrap();
    bytes[2] ^= 1;
    fs::write(&first, bytes).unwrap();
    assert!(matches!(
        Store::open(&fresh.0, AUTHORITY, LIMITS, &mut meter()),
        Err(Error::Corrupt)
    ));
    fs::remove_file(first).unwrap();
    assert!(matches!(
        Store::open(&fresh.0, AUTHORITY, LIMITS, &mut meter()),
        Err(Error::Corrupt)
    ));
}

fn cumulative_transition_budget() {
    let rows = roster(0, None);
    let (plan, review) = specimen(&rows);
    let receipt = endpoint(Checkpoint::Genesis);
    let lock = |store: &mut Store, meter: &mut Meter| {
        store.lock_endpoint(
            REVIEWER,
            plan.inputs.run,
            plan.digest(),
            Checkpoint::Genesis,
            receipt,
            meter,
        )
    };
    let release = |store: &mut Store, meter: &mut Meter| {
        store.release_genesis(CUSTODIAN, plan.inputs.run, 0, meter)
    };
    let baseline = Scratch::new();
    let mut store = baseline.open();
    freeze(&mut store, 0, plan, Some(&review), &rows, &mut meter()).unwrap();
    let mut budget = meter();
    lock(&mut store, &mut budget).unwrap();
    release(&mut store, &mut budget).unwrap();
    let demand = METER.write - budget.write;

    for write in [demand - 1, demand, demand + 1] {
        let candidate = Scratch::new();
        let mut store = candidate.open();
        freeze(&mut store, 0, plan, Some(&review), &rows, &mut meter()).unwrap();
        let mut budget = Meter { write, ..METER };
        lock(&mut store, &mut budget).unwrap();
        let result = release(&mut store, &mut budget);
        if write < demand {
            limit(result, "write");
            assert!(!candidate.0.join("0000000000000003").exists());
            drop(store);
            release(&mut candidate.open(), &mut meter()).unwrap();
        } else {
            result.unwrap();
        }
        for record in ["0000000000000002", "0000000000000003"] {
            assert_eq!(
                fs::read(candidate.0.join(record)).unwrap(),
                fs::read(baseline.0.join(record)).unwrap()
            );
        }
    }
}

fn private_directory() {
    let temp = Scratch::new();
    let shared = temp.0.join("shared");
    #[cfg(unix)]
    {
        DirBuilder::new().mode(0o700).create(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o750)).unwrap();
    }
    #[cfg(windows)]
    {
        Directory::open_private(&temp.0)
            .unwrap()
            .create_private_child(&Name::text("shared").unwrap())
            .unwrap();
        assert!(
            std::process::Command::new("icacls")
                .arg(&shared)
                .args(["/grant", "*S-1-5-32-545:(RX)"])
                .status()
                .unwrap()
                .success()
        );
    }
    assert!(matches!(
        Store::open(&shared, AUTHORITY, LIMITS, &mut meter()),
        Err(Error::Denied)
    ));
    let alias = temp.0.join("alias");
    #[cfg(unix)]
    symlink(shared, &alias).unwrap();
    #[cfg(windows)]
    assert!(
        std::process::Command::new("pwsh")
            .args([
                "-NoProfile",
                "-Command",
                "$ErrorActionPreference = 'Stop'; New-Item -ItemType Junction -Path $env:NACRE_TEST_JUNCTION -Target $env:NACRE_TEST_JUNCTION_TARGET",
            ])
            .env("NACRE_TEST_JUNCTION", &alias)
            .env("NACRE_TEST_JUNCTION_TARGET", &shared)
            .status()
            .unwrap()
            .success()
    );
    #[cfg(unix)]
    assert!(matches!(
        Store::open(&alias, AUTHORITY, LIMITS, &mut meter()),
        Err(Error::Io(_))
    ));
    #[cfg(windows)]
    assert!(matches!(
        Store::open(&alias, AUTHORITY, LIMITS, &mut meter()),
        Err(Error::Io(_) | Error::Denied)
    ));
    #[cfg(windows)]
    fs::remove_dir(&alias).unwrap();
    for authority in [
        Authority {
            reviewer: CUSTODIAN,
            ..AUTHORITY
        },
        Authority {
            reviewer: [0; 32],
            ..AUTHORITY
        },
    ] {
        invalid(
            Store::open(&temp.0, authority, LIMITS, &mut meter()),
            "missing independent reviewer",
        );
    }
}

#[test]
fn pilot_audit_lock_before_open() {
    lock_order_and_restart();
    aborted_opening_retires_families();
    reviewed_plan_and_quotas();
    file_boundaries();
    storage_and_retry();
    cumulative_transition_budget();
    private_directory();
}

#[test]
fn sealed_packs_are_reserved_across_runs_and_roles() {
    let dir = Scratch::new();
    let rows = roster(0, None);
    let (plan, approval) = specimen(&rows);
    let run = plan.inputs.run;
    let mid = [
        endpoint(Checkpoint::Genesis).endpoint,
        endpoint(Checkpoint::Midpoint).endpoint,
    ];
    let mut store = dir.open();
    freeze(&mut store, 0, plan, Some(&approval), &rows, &mut meter()).unwrap();
    start(&mut store, plan);
    pin(
        &mut store,
        plan,
        Checkpoint::Midpoint,
        endpoint(Checkpoint::Midpoint),
    )
    .unwrap();
    store
        .open_pack(CUSTODIAN, run, Pack::Midpoint, &mid, &SECRET, &mut meter())
        .unwrap();
    store
        .abort(CUSTODIAN, run, Pack::Midpoint, &mut meter())
        .unwrap();
    let next_rows = roster(30_000, None);
    let (mut candidate, mut approval) = plan_and_review(
        175,
        None,
        &next_rows,
        &[],
        PriorExposure::NoKnownExposure,
        sealed(INVENTORY),
    );

    // Repeat against the live and replayed index, including packs never opened.
    assert_sealed_reservations(&mut store, &next_rows, &mut candidate, &mut approval);
    drop(store);
    let mut store = dir.open();
    assert_sealed_reservations(&mut store, &next_rows, &mut candidate, &mut approval);
    let mut files = ALTERNATE_FILES;
    files[0] = INVENTORY;
    set_files(&mut candidate, &mut approval, files);
    freeze_files(
        &mut store,
        0,
        candidate,
        Some(&approval),
        &next_rows,
        &mut meter(),
        files,
    )
    .unwrap();
}

fn assert_sealed_reservations(
    store: &mut Store,
    rows: &[Family],
    candidate: &mut Plan<'_>,
    approval: &mut Review<'_>,
) {
    for old in [MIDPOINT, FINAL, LONG] {
        for role in 0..4 {
            let mut files = ALTERNATE_FILES;
            files[role] = old;
            set_files(candidate, approval, files);
            let mut budget = meter();
            invalid(
                freeze_files(
                    store,
                    0,
                    *candidate,
                    Some(approval),
                    rows,
                    &mut budget,
                    files,
                ),
                "sealed audit identity already reserved",
            );
            assert_eq!(budget.read, METER.read);
            assert_eq!(budget.write, METER.write);
            assert!(
                store
                    .family_status(CUSTODIAN, rows[0].component, &mut meter())
                    .unwrap()
                    .is_none()
            );
        }
    }
}

fn open_midpoint(store: &mut Store, run: Hash, meter: &mut Meter) -> Result<PackOpening, Error> {
    let mid = [
        endpoint(Checkpoint::Genesis).endpoint,
        endpoint(Checkpoint::Midpoint).endpoint,
    ];
    store.open_pack(CUSTODIAN, run, Pack::Midpoint, &mid, &SECRET, meter)
}

#[test]
fn acknowledgment_publication_stops() {
    let rows = roster(0, None);
    let (plan, approval) = specimen(&rows);
    let run = plan.inputs.run;
    let publish = |position, store: &mut Store| match position {
        1 => freeze(store, 0, plan, Some(&approval), &rows, &mut meter()).map(|_| ()),
        5 => open_midpoint(store, run, &mut meter()).map(|_| ()),
        6 => store.begin_scoring(CUSTODIAN, run, Pack::Midpoint, &mut meter()),
        _ => unreachable!(),
    };
    for position in [1, 5, 6] {
        let prepare = |store: &mut Store| {
            if position >= 5 {
                publish(1, store).unwrap();
                start(store, plan);
                pin(
                    store,
                    plan,
                    Checkpoint::Midpoint,
                    endpoint(Checkpoint::Midpoint),
                )
                .unwrap();
            }
            if position >= 6 {
                publish(5, store).unwrap();
            }
        };
        let name = format!("{position:016x}");
        let acknowledged = Scratch::new();
        let mut store = acknowledged.open();
        prepare(&mut store);
        let previous_ack = fs::read(acknowledged.0.join(".ack")).unwrap();
        publish(position, &mut store).unwrap();
        drop(store);
        let entry = fs::read(acknowledged.0.join(&name)).unwrap();
        let ack = fs::read(acknowledged.0.join(".ack")).unwrap();
        assert_ne!(ack, previous_ack);

        // These are the possible files when stopping before or after each
        // write, file sync, rename and directory sync in publication.
        for (entry_stage, entry_final, ack_stage, ack_final) in [
            (None, false, None, false),
            (Some(&entry[..entry.len() / 2]), false, None, false),
            (Some(entry.as_slice()), false, None, false),
            (None, true, None, false),
            (None, true, Some(&ack[..ack.len() / 2]), false),
            (None, true, Some(ack.as_slice()), false),
            (None, true, None, true),
        ] {
            let dir = Scratch::new();
            prepare(&mut dir.open());
            assert_eq!(fs::read(dir.0.join(".ack")).unwrap(), previous_ack);
            if let Some(bytes) = entry_stage {
                private_write(&dir, ".pending", bytes);
            }
            if entry_final {
                private_write(&dir, &name, &entry);
            }
            if let Some(bytes) = ack_stage {
                private_write(&dir, ".ack.pending", bytes);
            }
            if ack_final {
                private_write(&dir, ".ack", &ack);
            }
            let mut store = dir.open();
            assert_eq!(
                store.discarded_unacknowledged_tail(),
                entry_stage.is_some() || ack_stage.is_some() || (entry_final && !ack_final)
            );
            assert!(!dir.0.join(".pending").exists());
            assert!(!dir.0.join(".ack.pending").exists());
            assert_eq!(dir.0.join(&name).exists(), ack_final);
            assert_eq!(
                fs::read(dir.0.join(".ack")).unwrap(),
                if ack_final { &ack } else { &previous_ack }.as_slice()
            );
            let status = store
                .family_status(CUSTODIAN, rows[0].component, &mut meter())
                .unwrap();
            match (position, ack_final) {
                (1, false) => assert!(status.is_none()),
                (1, true) | (5, false) => assert!(status.unwrap().reserved),
                (5, true) | (6, false) => {
                    let status = status.unwrap();
                    assert!(status.exposed);
                    assert!(!status.used);
                }
                (6, true) => assert!(status.unwrap().used),
                _ => unreachable!(),
            }
            let repeated = publish(position, &mut store);
            assert_eq!(repeated.is_ok(), !ack_final);
            assert_eq!(fs::read(dir.0.join(&name)).unwrap(), entry);
            assert_eq!(fs::read(dir.0.join(".ack")).unwrap(), ack);
        }

        // Staging the entry succeeded, but the live acknowledgment write
        // failed. The same handle must refuse service until verified replay.
        let interrupted = Scratch::new();
        let mut store = interrupted.open();
        prepare(&mut store);
        private_write(&interrupted, ".ack.pending", b"incomplete");
        assert!(matches!(publish(position, &mut store), Err(Error::Io(_))));
        assert!(matches!(
            store.family_status(CUSTODIAN, rows[0].component, &mut meter()),
            Err(Error::Corrupt)
        ));
        drop(store);
        publish(position, &mut interrupted.open()).unwrap();

        // Missing newest acknowledged entry, even with its full staged bytes,
        // must never roll back the freeze, exposure or use decision.
        fs::rename(acknowledged.0.join(&name), acknowledged.0.join(".pending")).unwrap();
        expect_corrupt(&acknowledged);
        assert!(acknowledged.0.join(".pending").exists());
        assert_eq!(fs::read(acknowledged.0.join(".ack")).unwrap(), ack);
        private_write(&acknowledged, &name, &entry);
        for size in [ack.len() - 1, ack.len() + 1] {
            let mut malformed = ack.clone();
            malformed.resize(size, 0);
            private_write(&acknowledged, ".ack", &malformed);
            expect_corrupt(&acknowledged);
        }
        let mut damaged = ack.clone();
        damaged[0] ^= 1;
        private_write(&acknowledged, ".ack", &damaged);
        expect_corrupt(&acknowledged);
        fs::remove_file(acknowledged.0.join(".ack")).unwrap();
        expect_corrupt(&acknowledged);
    }
}

fn private_write(dir: &Scratch, name: &str, bytes: &[u8]) {
    #[cfg(unix)]
    {
        let path = dir.0.join(name);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(windows)]
    {
        if name == ".ack" {
            take_raw_snapshot(dir);
        }
        let dir = Directory::open_private(&dir.0).unwrap();
        let name = Name::text(name).unwrap();
        let file = match dir.open_mutable(&name) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => dir.create_file(&name),
            result => result,
        }
        .unwrap();
        file.io().set_len(0).unwrap();
        file.io().write_all_at(0, bytes).unwrap();
    }
}

#[cfg(windows)]
fn take_raw_snapshot(dir: &Scratch) {
    match fs::remove_dir_all(dir.0.join(".ack-redo")) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => panic!("remove acknowledgment fixture redo: {error}"),
    }
}

#[test]
fn existing_stage_files_charge_only_bytes_written() {
    let rows = roster(0, None);
    let (plan, approval) = specimen(&rows);
    for (stage, written) in [(".pending", 0), (".ack.pending", 472_301)] {
        let dir = Scratch::new();
        let mut store = dir.open();
        private_write(&dir, stage, b"");
        let mut budget = meter();
        let result = freeze(&mut store, 0, plan, Some(&approval), &rows, &mut budget);
        assert!(
            matches!(result, Err(Error::Io(error)) if error.kind() == io::ErrorKind::AlreadyExists)
        );
        assert_eq!(METER.write - budget.write, written);
        assert_eq!(fs::metadata(dir.0.join(stage)).unwrap().len(), 0);
        let entry = dir.0.join("0000000000000001");
        if written == 0 {
            assert!(!entry.exists());
        } else {
            assert_eq!(fs::metadata(entry).unwrap().len(), written);
        }
        assert!(matches!(
            store.family_status(CUSTODIAN, rows[0].component, &mut meter()),
            Err(Error::Corrupt)
        ));
        drop(store);
        drop(dir.open());
        assert_empty_journal(&dir);
    }
}

#[test]
fn pin_uses_the_admitted_record_buffer() {
    let rows = roster(0, None);
    let (plan, approval) = specimen(&rows);
    for buffer in [268, 269, 270] {
        let dir = Scratch::new();
        let mut store = dir.open();
        freeze(&mut store, 0, plan, Some(&approval), &rows, &mut meter()).unwrap();
        let mut budget = Meter { buffer, ..METER };
        let result = store.lock_endpoint(
            REVIEWER,
            plan.inputs.run,
            plan.digest(),
            Checkpoint::Genesis,
            endpoint(Checkpoint::Genesis),
            &mut budget,
        );
        let record = dir.0.join("0000000000000002");
        if buffer < 269 {
            limit(result, "buffer");
            assert_eq!(METER.write - budget.write, 0);
            assert!(!record.exists());
        } else {
            result.unwrap();
            assert_eq!(METER.write - budget.write, 269 + 138);
            assert_eq!(fs::metadata(record).unwrap().len(), 269);
        }
    }
}

#[test]
fn restoring_the_previous_acknowledgment_discards_the_newest_entry() {
    let rows = roster(0, None);
    let (plan, approval) = specimen(&rows);
    let run = plan.inputs.run;
    let dir = Scratch::new();
    let mut store = dir.open();
    freeze(&mut store, 0, plan, Some(&approval), &rows, &mut meter()).unwrap();
    start(&mut store, plan);
    pin(
        &mut store,
        plan,
        Checkpoint::Midpoint,
        endpoint(Checkpoint::Midpoint),
    )
    .unwrap();
    let previous_ack = fs::read(dir.0.join(".ack")).unwrap();
    let opening = open_midpoint(&mut store, run, &mut meter()).unwrap();
    drop(store);
    let current_ack = fs::read(dir.0.join(".ack")).unwrap();
    assert_ne!(previous_ack, current_ack);
    let tail = dir.0.join("0000000000000005");
    let entry = fs::read(&tail).unwrap();
    private_write(&dir, ".ack", &previous_ack);
    let mut store = dir.open();
    assert!(!tail.exists());
    assert_eq!(fs::read(dir.0.join(".ack")).unwrap(), previous_ack);
    assert!(
        store
            .family_status(CUSTODIAN, rows[0].component, &mut meter())
            .unwrap()
            .unwrap()
            .reserved
    );
    assert_eq!(
        open_midpoint(&mut store, run, &mut meter()).unwrap(),
        opening
    );
    assert_eq!(fs::read(tail).unwrap(), entry);
    assert_eq!(fs::read(dir.0.join(".ack")).unwrap(), current_ack);
}

fn expect_corrupt(dir: &Scratch) {
    assert!(matches!(
        Store::open(&dir.0, AUTHORITY, LIMITS, &mut meter()),
        Err(Error::Corrupt)
    ));
}

#[test]
fn acknowledgment_binds_tail_and_requires_storage() {
    let rows = roster(0, None);
    let (plan, approval) = specimen(&rows);
    let opened = Scratch::new();
    let aborted = Scratch::new();
    for dir in [&opened, &aborted] {
        let mut store = dir.open();
        freeze(&mut store, 0, plan, Some(&approval), &rows, &mut meter()).unwrap();
        start(&mut store, plan);
        pin(
            &mut store,
            plan,
            Checkpoint::Midpoint,
            endpoint(Checkpoint::Midpoint),
        )
        .unwrap();
        if dir.0 == opened.0 {
            open_midpoint(&mut store, plan.inputs.run, &mut meter()).unwrap();
        } else {
            store
                .abort(CUSTODIAN, plan.inputs.run, Pack::Midpoint, &mut meter())
                .unwrap();
        }
    }
    // Both positions and checksums are valid. The acknowledgment belongs to
    // a different tail at the same position.
    let other_ack = fs::read(aborted.0.join(".ack")).unwrap();
    private_write(&opened, ".ack", &other_ack);
    expect_corrupt(&opened);

    // Losing the acknowledgment and the newest record still stops an
    // established store with earlier entries. Removing both files from
    // the first freeze leaves the same directory as before initialization.
    fs::remove_file(aborted.0.join(".ack")).unwrap();
    fs::remove_file(aborted.0.join("0000000000000005")).unwrap();
    expect_corrupt(&aborted);
    let empty = Scratch::new();
    freeze(
        &mut empty.open(),
        0,
        plan,
        Some(&approval),
        &rows,
        &mut meter(),
    )
    .unwrap();
    #[cfg(windows)]
    take_raw_snapshot(&empty);
    fs::remove_file(empty.0.join(".ack")).unwrap();
    fs::remove_file(empty.0.join("0000000000000001")).unwrap();
    assert!(
        empty
            .open()
            .family_status(CUSTODIAN, rows[0].component, &mut meter())
            .unwrap()
            .is_none()
    );

    let width = other_ack.len() as u64;
    for resource in ["journal bytes", "write", "buffer"] {
        for demand in [width - 1, width, width + 1] {
            let dir = Scratch::new();
            let mut budget = meter();
            let mut limits = LIMITS;
            match resource {
                "journal bytes" => limits.journal_bytes = demand,
                "write" => budget.write = demand,
                "buffer" => budget.buffer = demand,
                _ => unreachable!(),
            }
            let available_write = budget.write;
            // Also covers interruption during creation of the initial acknowledgment.
            private_write(&dir, ".ack.pending", b"incomplete");
            let result = Store::open(&dir.0, AUTHORITY, limits, &mut budget);
            if demand < width {
                limit(result, resource);
                assert!(!dir.0.join(".ack").exists());
            } else {
                drop(result.unwrap());
                assert_empty_journal(&dir);
                assert_eq!(available_write - budget.write, width);
            }
        }
    }
}

#[test]
fn transition_lookups_spend_visits_even_without_writes() {
    let dir = Scratch::new();
    let mut store = dir.open();
    let rows = roster(0, None);
    let (plan, approval) = specimen(&rows);
    let run = plan.inputs.run;
    freeze(&mut store, 0, plan, Some(&approval), &rows, &mut meter()).unwrap();
    start(&mut store, plan);

    for visits in [0, 1, 2] {
        let mut budget = Meter { visits, ..METER };
        let repeated = store.lock_endpoint(
            REVIEWER,
            run,
            plan.digest(),
            Checkpoint::Genesis,
            endpoint(Checkpoint::Genesis),
            &mut budget,
        );
        if visits == 0 {
            limit(repeated, "visits");
        } else {
            repeated.unwrap();
        }
        assert_eq!(budget.visits, visits.saturating_sub(1));
        assert_eq!(budget.write, METER.write);
    }
    let mut budget = Meter { visits: 6, ..METER };
    invalid(
        open_midpoint(&mut store, run, &mut budget),
        "missing independently locked endpoint",
    );
    invalid(
        store.release_genesis(CUSTODIAN, id(900), 0, &mut budget),
        "unknown audit run",
    );
    invalid(
        store.lock_endpoint(
            REVIEWER,
            run,
            id(900),
            Checkpoint::Genesis,
            endpoint(Checkpoint::Genesis),
            &mut budget,
        ),
        "endpoint lock plan",
    );
    invalid(
        store.review_opening(REVIEWER, run, Pack::Midpoint, &SECRET, &mut budget),
        "audit pack still sealed",
    );
    assert!(
        store
            .family_status(CUSTODIAN, rows[0].component, &mut budget)
            .unwrap()
            .unwrap()
            .reserved
    );
    assert_eq!(budget.visits, 0);
    limit(store.results(REVIEWER, run, &mut budget), "visits");
    assert_eq!(budget.write, METER.write);
}

#[test]
fn extra_panels_are_predeclared_metered_and_replayable() {
    let assignments = [Pack::Final, Pack::Midpoint];
    let rows = roster_with_extras(0, assignments.len());
    let (plan, approval) = plan_with_extras(
        215,
        &assignments,
        &rows,
        &[],
        PriorExposure::Uncertain,
        sealed(INVENTORY),
    );
    for count in [rows.len() - 1, rows.len(), rows.len() + 1] {
        assert_eq!(
            check_family_count(2, count, assignments.len()).is_ok(),
            count == rows.len()
        );
    }
    limit(check_family_count(2, 0, usize::MAX), "audit families");
    let dir = Scratch::new();
    let mut store = dir.open();
    let mut budget = meter();
    let reversed = [Pack::Midpoint, Pack::Final];
    invalid(
        freeze(
            &mut store,
            0,
            Plan {
                extra_panels: &reversed,
                ..plan
            },
            Some(&approval),
            &rows,
            &mut budget,
        ),
        "independent split review or prior exposure",
    );
    let mut changed = rows.clone();
    changed[9 * DRAW_ROWS].panel = 8;
    invalid(
        freeze(&mut store, 0, plan, Some(&approval), &changed, &mut meter()),
        "excess audit quota",
    );
    budget = meter();
    freeze(&mut store, 0, plan, Some(&approval), &rows, &mut budget).unwrap();
    let freeze_visits = METER.visits - budget.visits;
    assert_eq!(freeze_visits, 3 * rows.len() as u64 + 15);
    drop(store);
    let record = fs::metadata(dir.0.join("0000000000000001")).unwrap().len();
    let mut replay = meter();
    let mut store = Store::open(&dir.0, AUTHORITY, LIMITS, &mut replay).unwrap();
    let replay_visits = METER.visits - replay.visits;
    assert_eq!(replay_visits, 4 * rows.len() as u64 + 18);
    start(&mut store, plan);
    pin(
        &mut store,
        plan,
        Checkpoint::Midpoint,
        endpoint(Checkpoint::Midpoint),
    )
    .unwrap();
    open_midpoint(&mut store, plan.inputs.run, &mut meter()).unwrap();
    let first_extra = rows[8 * DRAW_ROWS];
    let second_extra = rows[9 * DRAW_ROWS];
    family_status(&store, first_extra, [true, false, false, false]);
    family_status(&store, second_extra, [false, false, true, false]);
    drop(store);

    for visits in [freeze_visits - 1, freeze_visits, freeze_visits + 1] {
        let dir = Scratch::new();
        let result = freeze(
            &mut dir.open(),
            0,
            plan,
            Some(&approval),
            &rows,
            &mut Meter { visits, ..METER },
        );
        if visits < freeze_visits {
            limit(result, "visits");
            assert_empty_journal(&dir);
        } else {
            assert_eq!(result.unwrap(), plan.digest());
        }
    }

    let dir = Scratch::new();
    freeze(
        &mut dir.open(),
        0,
        plan,
        Some(&approval),
        &rows,
        &mut meter(),
    )
    .unwrap();
    // Replay holds the record, pack assignments and one additional quota array.
    let replay_buffer =
        record + (assignments.len() * size_of::<Pack>() + size_of_val(&QUOTAS)) as u64;
    for (resource, demand) in [("visits", replay_visits), ("buffer", replay_buffer)] {
        for allowance in [demand - 1, demand, demand + 1] {
            let mut budget = meter();
            if resource == "visits" {
                budget.visits = allowance;
            } else {
                budget.buffer = allowance;
            }
            let result = Store::open(&dir.0, AUTHORITY, LIMITS, &mut budget);
            if allowance < demand {
                limit(result, resource);
            } else {
                family_status(&result.unwrap(), second_extra, [true, false, false, false]);
            }
        }
    }
}

#[test]
fn original_plan_and_roster_bytes_replay() {
    for increment in [None, Some(Pack::Midpoint), Some(Pack::Final)] {
        let rows = roster(0, increment);
        let (plan, approval) = plan_and_review(
            225,
            increment,
            &rows,
            &[],
            PriorExposure::Uncertain,
            sealed(INVENTORY),
        );
        let mut original = plan.inputs.encode_to_vec();
        increment.encode(&mut original);
        let mut hash = blake3::Hasher::new_derive_key("nacre private audit plan v1");
        hash.update(&original);
        assert_eq!(plan.digest(), *hash.finalize().as_bytes());

        let dir = Scratch::new();
        freeze(
            &mut dir.open(),
            0,
            plan,
            Some(&approval),
            &rows,
            &mut meter(),
        )
        .unwrap();
        PriorExposure::Uncertain.encode(&mut original);
        for row in &rows {
            row.component.encode(&mut original);
            (row.panel as u8).encode(&mut original);
            row.kind.encode(&mut original);
            row.ids.encode(&mut original);
        }
        let mut record = 1u16.to_le_bytes().to_vec();
        record.extend_from_slice(&[0; 32]);
        record.extend_from_slice(&CUSTODIAN);
        record.extend_from_slice(&REVIEWER);
        record.extend_from_slice(&plan.inputs.run);
        record.push(1);
        record.extend_from_slice(&original);
        let mut hash = blake3::Hasher::new_derive_key("nacre private audit journal v1");
        hash.update(&record);
        let tail = hash.finalize();
        record.extend_from_slice(tail.as_bytes());
        assert_eq!(fs::read(dir.0.join("0000000000000001")).unwrap(), record);

        let mut ack = 1u16.to_le_bytes().to_vec();
        ack.extend_from_slice(&CUSTODIAN);
        ack.extend_from_slice(&REVIEWER);
        ack.extend_from_slice(&1u64.to_le_bytes());
        ack.extend_from_slice(tail.as_bytes());
        let mut hash = blake3::Hasher::new_derive_key("nacre private audit acknowledgment v1");
        hash.update(&ack);
        ack.extend_from_slice(hash.finalize().as_bytes());
        assert_eq!(fs::read(dir.0.join(".ack")).unwrap(), ack);
        start(&mut dir.open(), plan);
    }
}

#[test]
fn panel_tags_extend_past_a_byte_with_sufficient_resources() {
    const EXTRAS: usize = 248;
    let mut extra_panels = [Pack::Midpoint; EXTRAS];
    extra_panels[EXTRAS - 2] = Pack::Final;
    let rows = roster_with_extras(0, EXTRAS);
    let (plan, approval) = plan_with_extras(
        250,
        &extra_panels,
        &rows,
        &[],
        PriorExposure::Uncertain,
        sealed(INVENTORY),
    );
    let dir = Scratch::new();
    limit(
        freeze(
            &mut dir.open(),
            0,
            plan,
            Some(&approval),
            &rows,
            &mut meter(),
        ),
        "indexed families",
    );

    let mut budget = Meter {
        read: 64 * MIB,
        write: 64 * MIB,
        buffer: 64 * MIB,
        visits: 2_000_000,
    };
    let limits = Limits {
        journal_bytes: 64 * MIB,
        indexed_families: rows.len(),
        ..LIMITS
    };
    let mut store = Store::open(&dir.0, AUTHORITY, limits, &mut budget).unwrap();
    freeze(&mut store, 0, plan, Some(&approval), &rows, &mut budget).unwrap();
    drop(store);

    budget.visits = 2_000_000;
    let mut store = Store::open(&dir.0, AUTHORITY, limits, &mut budget).unwrap();
    start(&mut store, plan);
    pin(
        &mut store,
        plan,
        Checkpoint::Midpoint,
        endpoint(Checkpoint::Midpoint),
    )
    .unwrap();
    open_midpoint(&mut store, plan.inputs.run, &mut meter()).unwrap();
    for (panel, exposed) in [(254, true), (255, false), (256, true)] {
        let row = rows.iter().find(|row| row.panel == panel).unwrap();
        family_status(&store, *row, [!exposed, false, exposed, false]);
    }
}

#[test]
fn acknowledged_audit_record_survives_process_exit() {
    const CHILD: &str = "NACRE_TEST_AUDIT_PROCESS_EXIT_ROOT";
    let rows = roster(0, None);
    let (plan, approval) = specimen(&rows);
    if let Some(path) = std::env::var_os(CHILD) {
        let mut store = Store::open(&PathBuf::from(path), AUTHORITY, LIMITS, &mut meter()).unwrap();
        freeze(&mut store, 0, plan, Some(&approval), &rows, &mut meter()).unwrap();
        std::process::exit(0);
    }

    let scratch = Scratch::new();
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "acknowledged_audit_record_survives_process_exit"])
        .env(CHILD, &scratch.0)
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let store = scratch.open();
    assert!(scratch.0.join("0000000000000001").exists());
    family_status(&store, rows[0], [true, false, false, false]);
}

#[test]
fn busy_acknowledgment_replacement_can_be_retried() {
    let scratch = Scratch::new();
    let store = scratch.open();
    let old = fs::read(scratch.0.join(".ack")).unwrap();
    let rows = roster(0, None);
    let (plan, approval) = specimen(&rows);
    #[cfg(unix)]
    {
        assert!(matches!(
            Store::open(&scratch.0, AUTHORITY, LIMITS, &mut meter()),
            Err(Error::Busy)
        ));
        assert_eq!(fs::read(scratch.0.join(".ack")).unwrap(), old);
        drop(store);
    }
    #[cfg(windows)]
    {
        use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt};

        const SHARE_READ_WRITE: u32 = 3;
        let mut store = store;
        let reader = OpenOptions::new()
            .read(true)
            .share_mode(SHARE_READ_WRITE)
            .open(scratch.0.join(".ack"))
            .unwrap();
        let result = freeze(&mut store, 0, plan, Some(&approval), &rows, &mut meter());
        assert!(matches!(result, Err(Error::Busy)), "{result:?}");
        assert_eq!(fs::read(scratch.0.join(".ack")).unwrap(), old);
        drop(store);
        drop(reader);
    }

    let mut store = scratch.open();
    assert!(!scratch.0.join("0000000000000001").exists());
    freeze(&mut store, 0, plan, Some(&approval), &rows, &mut meter()).unwrap();
    assert!(scratch.0.join("0000000000000001").exists());
}

#[test]
fn replacing_a_live_audit_tail_is_detected() {
    let scratch = Scratch::new();
    let mut store = scratch.open();
    let rows = roster(0, None);
    let (plan, approval) = specimen(&rows);
    freeze(&mut store, 0, plan, Some(&approval), &rows, &mut meter()).unwrap();

    let name = "0000000000000001";
    let tail = scratch.0.join(name);
    let bytes = fs::read(&tail).unwrap();
    private_write(&scratch, ".replacement", &bytes);
    fs::remove_file(&tail).unwrap();
    fs::rename(scratch.0.join(".replacement"), &tail).unwrap();
    assert!(matches!(
        store.family_status(CUSTODIAN, rows[0].component, &mut meter()),
        Err(Error::Corrupt)
    ));
    assert_eq!(fs::read(tail).unwrap(), bytes);
}
