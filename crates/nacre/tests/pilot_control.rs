#[path = "../src/control.rs"]
mod control;

use std::{fs, path::PathBuf};

#[cfg(windows)]
use nacre_host::windows::files::{Directory, Name};
#[cfg(unix)]
use std::{fs::DirBuilder, os::unix::fs::DirBuilderExt};

use control::{
    Arm, ArmImport, Budget, Capture, CheckedLaunch, Controls, Cut, DevicePrice, DeviceUse, Error,
    Exposure, Gradient, HostPrice, Import, Isolation, Lineage, Matches, Outcome, Prices, Receipt,
    Resource, Review, ReviewedStore, RunManifest, Sample, Selection, import,
};
use nacre_codec::{Hash, Network};
use nacre_exam::{CatalogSource, Fixture as ExamFixture, ObjectKey};
use nacre_model::{Config, Profile, Weights};
use nacre_order::node::{Coordinator, Select};
use nacre_replay::{TraceFile, fixture_genesis_objects, live_documents, parse_hash};
use nacre_rules::{GenesisBundle, ParameterTable, PoolCommitments};
use nacre_store::{Manifest, Store};
use nacre_text::{TOKENIZER_ID, Tokenizer};

const fn id(label: u8) -> Hash {
    [label; 32]
}

const SAMPLE: Sample = Sample {
    digest: id(1),
    tokens: 1,
    passes: 1,
};
const ALLOWED: &[Hash] = &[SAMPLE.digest, id(2)];
const PRICES: &[DevicePrice] = &[DevicePrice {
    class: id(63),
    per_tick: Some(1),
    host: HostPrice::Bundled,
    attempted_ticks: 5,
}];
const DEVICE: DeviceUse = DeviceUse {
    class: PRICES[0].class,
    ticks: 1,
    host_core_ticks: 0,
    separately_billed_host_core_ticks: 0,
};
const EXPOSURE: Exposure = Exposure {
    tokens: 100,
    passes: 100,
    provider_calls: 100,
    provider_tokens: 100,
    provider_spend: 1000,
};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let mut nonce = [0; 8];
        getrandom::fill(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!(
            "nacre-control-{}-{:016x}",
            std::process::id(),
            u64::from_le_bytes(nonce)
        ));
        #[cfg(unix)]
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        #[cfg(windows)]
        Directory::open(path.parent().unwrap())
            .unwrap()
            .create_private_child(&Name::native(path.file_name().unwrap()).unwrap())
            .unwrap();
        Self(path)
    }

    fn stores(&self) -> [Store; 2] {
        [
            Store::open(self.0.join("zero")).unwrap(),
            Store::open(self.0.join("ordinary")).unwrap(),
        ]
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

struct Fixture {
    scratch: Scratch,
    tokenizer: Tokenizer,
    launch: CheckedLaunch,
    ordinary: Manifest,
    zero_changed: Manifest,
    ordinary_changed: Manifest,
}

#[derive(Clone, Copy)]
struct GenesisSource<'a>(&'a TraceFile);

impl CatalogSource for GenesisSource<'_> {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        Ok(self.0.get(key.kind.name(), &key.id).map(|record| {
            assert!(record.wire().len() <= max);
            record.wire().to_vec()
        }))
    }
}

fn checked_launch(scratch: &Scratch) -> CheckedLaunch {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let objects = fixture_genesis_objects(&root).unwrap();
    let raw = |kind, summary| {
        let id = parse_hash(objects.summary(summary).unwrap().as_str().unwrap()).unwrap();
        objects.get(kind, &id).unwrap().wire()
    };
    let pool = PoolCommitments::from_raw(raw("Pool", "pool"), raw("Suites", "guards")).unwrap();
    let parameters = ParameterTable::private_tiny();
    let bundle = GenesisBundle::build(
        Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
        1_800_000_000_000,
        Profile::NacreTiny,
        &live_documents(&root).unwrap(),
        &parameters,
        pool,
    )
    .unwrap();
    let node: Coordinator<_, ExamFixture> = Coordinator::fixture(
        &scratch.0.join("launch"),
        &bundle.genesis,
        &parameters,
        GenesisSource(&objects),
        Vec::new(),
    )
    .unwrap();
    CheckedLaunch::from_pin(&node.read(Select::Height(0)).unwrap()).unwrap()
}

fn put_model(store: &Store, value: f32) -> Manifest {
    let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
    weights.tensor_mut("norm.weight").unwrap()[0] = value;
    store.ingest(&weights).unwrap()
}

const fn isolation(base: u8, private_inputs: &[Hash]) -> Isolation<'_> {
    Isolation {
        operator: id(base),
        principal: id(base + 1),
        workspace: id(base + 2),
        credentials: id(base + 3),
        signing_scope: id(base + 4),
        provider_account: id(base + 5),
        log: id(base + 6),
        private_inputs,
    }
}

impl Fixture {
    fn new() -> Self {
        let tokenizer = Tokenizer::load(
            std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("all three staged profile 0 files"),
        )
        .unwrap();
        assert_eq!(tokenizer.id(), TOKENIZER_ID);
        let scratch = Scratch::new();
        let [zero_store, ordinary_store] = scratch.stores();
        let zero = Manifest::genesis(Profile::NacreTiny).unwrap();
        assert!(
            zero.fields()
                .iter()
                .all(|(&digest, &size)| digest == nacre_store::zero_hash(size).unwrap())
        );
        let launch = checked_launch(&scratch);
        assert_eq!(launch.release().point.model, zero.model_hash());
        Self {
            scratch,
            tokenizer,
            launch,
            ordinary: put_model(&ordinary_store, 2.0),
            zero_changed: put_model(&zero_store, 1.0),
            ordinary_changed: put_model(&ordinary_store, 3.0),
        }
    }

    fn run(&self) -> RunManifest<'static> {
        RunManifest {
            run: id(3),
            launch_release: self.launch.release().id(),
            tokenizer: TOKENIZER_ID,
            inventory: id(4),
            allowed_samples: ALLOWED,
            access: id(5),
            environment: id(6),
            contributor: isolation(10, &const { [id(20)] }),
            zero_start: Arm {
                isolation: isolation(30, &const { [id(40)] }),
                start_model: self.launch.release().point.model,
                method: id(50),
                initial_optimizer_state: id(51),
                selection: Selection::Scheduled,
                transferred_proposals: false,
            },
            ordinary_start: Arm {
                isolation: isolation(70, &const { [id(80)] }),
                start_model: self.ordinary.model_hash(),
                method: id(53),
                initial_optimizer_state: id(54),
                selection: Selection::Scheduled,
                transferred_proposals: false,
            },
            reference_review: id(55),
            prices: Prices {
                unit: id(56),
                reference_gpu_hour: 25,
                cpu_core_tick: Some(1),
                devices: PRICES,
            },
            time_cut_ms: 10,
            attempted_cpu_core_ticks: 8,
            attempted_exposure: EXPOSURE,
            attempted_spend: 99,
            total_compute_cut: 100,
            spend_gap_bps: 200,
            end_ms: 50,
            exposure_ceiling: EXPOSURE,
            compute_ceiling: 1000,
        }
    }

    fn compare(
        &self,
        run: &RunManifest<'_>,
        histories: [&[Receipt<'_>]; 2],
        claimed: &RunManifest<'_>,
        receipts: [&[Receipt<'_>]; 2],
        budget: &mut Budget,
    ) -> Result<Controls, Error> {
        let stores = self.scratch.stores();
        self.compare_stores(&stores, run, histories, claimed, receipts, budget)
    }

    fn compare_stores(
        &self,
        [zero, ordinary]: &[Store; 2],
        run: &RunManifest<'_>,
        histories: [&[Receipt<'_>]; 2],
        claimed: &RunManifest<'_>,
        receipts: [&[Receipt<'_>]; 2],
        budget: &mut Budget,
    ) -> Result<Controls, Error> {
        let review = Review {
            launch: self.launch,
            profile: Profile::NacreTiny,
            tokenizer: &self.tokenizer,
            manifest: run,
            zero_history: histories[0],
            ordinary_history: histories[1],
            stores: [
                Some(ReviewedStore::inspect(run.zero_start.isolation.workspace, zero).unwrap()),
                Some(
                    ReviewedStore::inspect(run.ordinary_start.isolation.workspace, ordinary)
                        .unwrap(),
                ),
            ],
            lineage: Lineage::IndependentlyReviewed,
        };
        let input = Import {
            manifest: claimed,
            zero: ArmImport {
                store: zero,
                receipts: receipts[0],
            },
            ordinary: ArmImport {
                store: ordinary,
                receipts: receipts[1],
            },
        };
        let answer = import(&review, &input, budget);
        assert!(zero.current().unwrap().is_none());
        assert!(ordinary.current().unwrap().is_none());
        answer
    }

    fn matched(&self, run: &RunManifest<'_>, history: &[Receipt<'_>]) -> Result<Controls, Error> {
        self.compare(run, [history, &[]], run, [history, &[]], &mut unlimited())
    }
}

fn unlimited() -> Budget {
    Budget::new(u128::MAX, u128::MAX, u128::MAX, u128::MAX, u128::MAX)
}

#[test]
fn private_startup_and_store_provenance() {
    let fx = Fixture::new();
    let run = fx.run();
    let [zero, ordinary] = fx.scratch.stores();
    let stores = [
        Some(ReviewedStore::inspect(run.zero_start.isolation.workspace, &zero).unwrap()),
        Some(ReviewedStore::inspect(run.ordinary_start.isolation.workspace, &ordinary).unwrap()),
    ];
    let check = |run: &RunManifest<'_>, stores, lineage, zero: &Store, ordinary: &Store| {
        import(
            &Review {
                launch: fx.launch,
                profile: Profile::NacreTiny,
                tokenizer: &fx.tokenizer,
                manifest: run,
                zero_history: &[],
                ordinary_history: &[],
                stores,
                lineage,
            },
            &Import {
                manifest: run,
                zero: ArmImport {
                    store: zero,
                    receipts: &[],
                },
                ordinary: ArmImport {
                    store: ordinary,
                    receipts: &[],
                },
            },
            &mut unlimited(),
        )
        .map(|report| report.lineage)
    };
    let reviewed = Lineage::IndependentlyReviewed;
    assert_eq!(
        check(&run, stores, reviewed, &zero, &ordinary).unwrap(),
        reviewed
    );
    for (store_evidence, lineage) in [
        ([None, stores[1]], reviewed),
        (stores, Lineage::Inconclusive),
    ] {
        assert_eq!(
            check(&run, store_evidence, lineage, &zero, &ordinary).unwrap(),
            Lineage::Inconclusive
        );
    }

    let alias = fx.scratch.0.join("alias");
    #[cfg(unix)]
    std::os::unix::fs::symlink(fx.scratch.0.join("zero"), &alias).unwrap();
    #[cfg(windows)]
    {
        assert!(
            std::process::Command::new("pwsh")
            .args([
                "-NoProfile",
                "-Command",
                "$ErrorActionPreference = 'Stop'; New-Item -ItemType Junction -Path $env:NACRE_TEST_JUNCTION -Target $env:NACRE_TEST_JUNCTION_TARGET",
            ])
            .env("NACRE_TEST_JUNCTION", &alias)
            .env("NACRE_TEST_JUNCTION_TARGET", fx.scratch.0.join("zero"))
            .status()
                .unwrap()
                .success()
        );
        assert!(Store::open(&alias).is_err());
        fs::remove_dir(&alias).unwrap();
        let wrong_case = fx.scratch.0.join("ZERO");
        let refusal = Store::open(&wrong_case).err();
        assert!(
            matches!(&refusal, Some(nacre_store::Error::Io(error))
                if error.kind() == std::io::ErrorKind::PermissionDenied
                    && error.to_string() == "case or short-name alias"),
            "{wrong_case:?}: {refusal:?}"
        );
    }
    #[cfg(windows)]
    let alias = fx.scratch.0.join("zero");
    let alias = Store::open(alias).unwrap();
    assert_eq!(
        check(&run, stores, reviewed, &alias, &ordinary).unwrap(),
        reviewed
    );
    assert!(matches!(
        check(&run, [None; 2], reviewed, &alias, &zero),
        Err(Error::Invalid("shared control store"))
    ));
    let other = Store::open(fx.scratch.0.join("other")).unwrap();
    put_model(&other, 2.0);
    assert!(matches!(
        check(&run, stores, reviewed, &zero, &other),
        Err(Error::Invalid("control store origin"))
    ));
    let wrong_workspace = [
        Some(ReviewedStore::inspect(run.contributor.workspace, &zero).unwrap()),
        stores[1],
    ];
    assert!(matches!(
        check(&run, wrong_workspace, reviewed, &zero, &ordinary),
        Err(Error::Invalid("reviewed store workspace"))
    ));

    for private in [
        run.ordinary_start.start_model,
        run.ordinary_start.initial_optimizer_state,
    ] {
        let inputs = [private];
        let mut changed = run;
        changed.contributor.private_inputs = &inputs;
        assert!(matches!(
            check(&changed, stores, reviewed, &zero, &ordinary),
            Err(Error::Invalid("shared private input"))
        ));
    }
    let mut changed = run;
    changed.zero_start.isolation.log = run.contributor.workspace;
    assert!(matches!(
        check(&changed, stores, reviewed, &zero, &ordinary),
        Err(Error::Invalid("shared operator or access scope"))
    ));
    changed.zero_start.isolation.log = run.contributor.provider_account;
    assert_eq!(
        check(&changed, stores, reviewed, &zero, &ordinary).unwrap(),
        reviewed
    );

    // Equal optimizer state can arise from agreed public initialization.
    changed.zero_start.initial_optimizer_state = run.ordinary_start.initial_optimizer_state;
    assert_eq!(
        check(&changed, stores, reviewed, &zero, &ordinary).unwrap(),
        reviewed
    );
    let private = [changed.zero_start.initial_optimizer_state];
    changed.zero_start.isolation.private_inputs = &private;
    assert!(matches!(
        check(&changed, stores, reviewed, &zero, &ordinary),
        Err(Error::Invalid("shared private input"))
    ));
}

fn receipt(
    run: &RunManifest<'_>,
    ordinary: bool,
    ordinal: usize,
    start: u64,
    end: u64,
) -> Receipt<'static> {
    let arm = if ordinary {
        run.ordinary_start
    } else {
        run.zero_start
    };
    Receipt {
        ordinal,
        run: run.run,
        operator: arm.isolation.operator,
        provenance: id(60),
        geometry: run.zero_start.start_model,
        optimizer_before: arm.initial_optimizer_state,
        optimizer_after: arm.initial_optimizer_state,
        selection: Selection::Scheduled,
        transferred_proposals: false,
        start_ms: start,
        end_ms: end,
        continuation: false,
        outcome: Outcome::Completed,
        samples: &[],
        devices: &[DEVICE],
        cpu_core_ticks: 0,
        provider_calls: 0,
        provider_tokens: 0,
        provider_spend: Some(0),
        steps: 0,
        capture: Some(Capture {
            model: arm.start_model,
            gradient: Gradient::Zero,
        }),
    }
}

#[test]
fn optimizer_inputs_in_each_receipt() {
    let fx = Fixture::new();
    let mut run = fx.run();
    // Both arms start with the same public state and then independently reach
    // equal states. Only a declaration by another party makes an input invalid.
    run.ordinary_start.initial_optimizer_state = run.zero_start.initial_optimizer_state;
    let states = [
        run.zero_start.initial_optimizer_state,
        id(91),
        id(92),
        id(93),
    ];
    let [zero, ordinary] = [false, true].map(|ordinary| {
        std::array::from_fn::<_, 3, _>(|i| Receipt {
            optimizer_before: states[i],
            optimizer_after: states[i + 1],
            capture: None,
            ..receipt(&run, ordinary, i, i as u64, i as u64 + 1)
        })
    });
    let replay = |run: &RunManifest<'_>, histories, budget: &mut Budget| {
        fx.compare(run, histories, run, histories, budget)
    };
    let both = [&zero[..], &ordinary[..]];
    assert_eq!(
        replay(&run, both, &mut unlimited()).unwrap().lineage,
        Lineage::IndependentlyReviewed
    );
    for (slot, &state) in states.iter().enumerate() {
        let inputs = [state];
        for owner in 0..3 {
            let mut changed = run;
            match owner {
                0 => changed.contributor.private_inputs = &inputs,
                1 => changed.zero_start.isolation.private_inputs = &inputs,
                _ => changed.ordinary_start.isolation.private_inputs = &inputs,
            }
            let result = replay(&changed, both, &mut unlimited());
            if slot < zero.len() {
                assert!(
                    matches!(result, Err(Error::Invalid("shared private input"))),
                    "slot {slot}, owner {owner}: {result:?}"
                );
            } else {
                assert!(result.is_ok(), "an output alone is not an input");
            }
            if slot > 0 && owner > 0 {
                let own_history = if owner == 1 {
                    [&zero[..], &[]]
                } else {
                    [&[], &ordinary[..]]
                };
                assert!(replay(&changed, own_history, &mut unlimited()).is_ok());
            }
        }
    }

    let contributor = [id(85), id(86), id(87), id(94), id(95), id(96), id(97)];
    let other = [id(89), id(99), id(100)];
    run.contributor.private_inputs = &contributor;
    run.zero_start.isolation.private_inputs = &other;
    run.prices.devices = &[];
    let ordinary = ordinary.map(|row| Receipt {
        devices: &[],
        ..row
    });
    let demand = |run: &RunManifest<'_>, histories| {
        let mut budget = unlimited();
        let value = replay(run, histories, &mut budget).unwrap();
        (value, u128::MAX - budget.remaining(Resource::Comparisons))
    };
    let first = [&[][..], &ordinary[..1]];
    let all = [&[][..], &ordinary[..]];
    let (expected, with_inputs) = demand(&run, all);
    let first_with_inputs = demand(&run, first).1;
    let without_inputs = RunManifest {
        contributor: Isolation {
            private_inputs: &[],
            ..run.contributor
        },
        zero_start: Arm {
            isolation: Isolation {
                private_inputs: &[],
                ..run.zero_start.isolation
            },
            ..run.zero_start
        },
        ..run
    };
    // Each later receipt searches three entries in the seven-ID list and
    // two in the three-ID list. The first receipt uses the manifest check.
    assert_eq!(
        (with_inputs - first_with_inputs)
            - (demand(&without_inputs, all).1 - demand(&without_inputs, first).1),
        10
    );
    for allowance in [with_inputs - 1, with_inputs, with_inputs + 1] {
        let mut budget = limited(Resource::Comparisons, allowance);
        let result = replay(&run, all, &mut budget);
        if allowance < with_inputs {
            assert!(matches!(result, Err(Error::Budget(Resource::Comparisons))));
        } else {
            assert_eq!(result.unwrap(), expected);
            assert_eq!(
                budget.remaining(Resource::Comparisons),
                allowance - with_inputs
            );
        }
    }
}

fn timeline(fixture: &Fixture, run: &RunManifest<'_>, ordinary: bool) -> [Receipt<'static>; 7] {
    let model = if ordinary {
        fixture.ordinary_changed.model_hash()
    } else {
        fixture.zero_changed.model_hash()
    };
    let mut first = receipt(run, ordinary, 0, 0, 4);
    first.cpu_core_ticks = 1;
    first.provider_spend = Some(5);
    first.samples = &[SAMPLE];
    first.steps = 1;
    first.optimizer_after = id(90);

    let mut failed = receipt(run, ordinary, 1, 6, 8);
    failed.cpu_core_ticks = 1;
    failed.provider_spend = Some(1);
    failed.outcome = Outcome::Failed;
    failed.capture = None;
    failed.optimizer_before = id(90);
    failed.optimizer_after = id(91);

    let mut idle = receipt(run, ordinary, 2, 8, 9);
    idle.cpu_core_ticks = 1;
    idle.outcome = Outcome::Idle;
    idle.capture = None;
    idle.optimizer_before = id(91);
    idle.optimizer_after = id(91);

    let mut time = receipt(run, ordinary, 3, 9, 10);
    time.provider_spend = Some(70);
    time.capture = Some(Capture {
        model,
        gradient: Gradient::Nonzero,
    });
    time.optimizer_before = id(91);
    time.optimizer_after = id(90);
    time.steps = 2;

    let mut attempted = receipt(run, ordinary, 4, 10, 11);
    attempted.provider_spend = Some(1);
    attempted.capture = Some(Capture {
        model,
        gradient: Gradient::Unobserved,
    });
    attempted.optimizer_before = id(90);
    attempted.optimizer_after = id(90);

    let mut cost = receipt(run, ordinary, 5, 12, 21);
    cost.provider_spend = Some(14);
    cost.capture = attempted.capture;
    cost.continuation = true;
    cost.optimizer_before = id(90);
    cost.optimizer_after = id(90);

    let mut overshoot = receipt(run, ordinary, 6, 21, 22);
    overshoot.devices = &[DeviceUse { ticks: 0, ..DEVICE }];
    overshoot.provider_spend = Some(1);
    overshoot.capture = attempted.capture;
    overshoot.continuation = true;
    overshoot.optimizer_before = id(90);
    overshoot.optimizer_after = id(90);
    [first, failed, idle, time, attempted, cost, overshoot]
}

fn reopen_three_cuts(fx: &Fixture) {
    let run = fx.run();
    let zero = timeline(fx, &run, false);
    let ordinary = timeline(fx, &run, true);
    let histories = [&zero[..], &ordinary[..]];
    let expected = fx
        .compare(&run, histories, &run, histories, &mut unlimited())
        .unwrap();
    for arm in [&expected.zero_start, &expected.ordinary_start] {
        let [first, time, attempted, total, overshoot] = arm.checkpoints.as_slice() else {
            panic!("all five captures must remain visible");
        };
        assert_eq!(arm.time, Cut::Matched(*time));
        assert_eq!(
            arm.attempted_training,
            Cut::BelowSpendFloor {
                last: *attempted,
                floor: 98
            }
        );
        assert_eq!(arm.total_compute, Cut::Matched(*total));
        assert_eq!((time.ordinal, time.elapsed_ms, time.spend), (3, 10, 83));
        assert_eq!(
            (attempted.ordinal, attempted.elapsed_ms, attempted.spend),
            (4, 11, 85)
        );
        assert_eq!((total.ordinal, total.elapsed_ms, total.spend), (5, 21, 100));
        assert_eq!((overshoot.ordinal, overshoot.spend), (6, 101));
        assert_eq!(
            (total.continuation_ms, total.failed_ms, total.idle_ms),
            (9, 2, 1)
        );
        assert_eq!(
            (total.failed_intervals, total.steps, total.cpu_core_ticks),
            (1, 3, 3)
        );
        assert_eq!(
            (
                total.exposure.tokens,
                total.exposure.passes,
                total.exposure.provider_spend
            ),
            (1, 1, 91)
        );
        assert!(first.unchanged_from_previous && first.unchanged_from_start);
        assert_eq!(first.gradient, Gradient::Zero);
        assert!(!time.unchanged_from_previous && !time.unchanged_from_start);
        assert_eq!(time.gradient, Gradient::Nonzero);
        assert!(attempted.unchanged_from_previous && !attempted.unchanged_from_start);
        assert_eq!(attempted.gradient, Gradient::Unobserved);
    }
    assert_eq!(expected.run, run.run);
    assert_eq!(expected.launch_release, run.launch_release);
    assert_eq!(expected.ordinary_origin, run.ordinary_start.start_model);
    assert_eq!(expected.reference_review, run.reference_review);
    assert_eq!(expected.lineage, Lineage::IndependentlyReviewed);
    assert_eq!(expected.charge_unit, run.prices.unit);
    assert_eq!(expected.reference_gpu_hour, 25);
    assert_ne!(
        expected.zero_start.checkpoints[0].model,
        expected.ordinary_start.checkpoints[0].model
    );

    let mut reversed = zero;
    reversed.reverse();
    let mut rotated = ordinary;
    rotated.rotate_left(4);
    assert_eq!(
        fx.compare(
            &run,
            histories,
            &run,
            [&reversed, &rotated],
            &mut unlimited()
        )
        .unwrap(),
        expected
    );
}

fn time_and_spend_boundaries(fx: &Fixture) {
    let run = fx.run();
    let none = fx.matched(&run, &[]).unwrap().zero_start;
    assert!(none.checkpoints.is_empty());
    assert_eq!(
        [none.time, none.attempted_training, none.total_compute],
        [Cut::NoEligibleCheckpoint; 3]
    );

    for elapsed in [9, 10, 11] {
        let single = receipt(&run, false, 0, 0, elapsed);
        let result = fx.matched(&run, &[single]).unwrap().zero_start;
        assert_eq!(result.checkpoints.len(), 1);
        assert_eq!(
            result.time,
            if elapsed <= 10 {
                Cut::Matched(result.checkpoints[0])
            } else {
                Cut::NoEligibleCheckpoint
            }
        );
    }

    let first = receipt(&run, false, 0, 0, 10);
    let mut same_time = receipt(&run, false, 1, 10, 10);
    same_time.capture.as_mut().unwrap().model = fx.zero_changed.model_hash();
    let two = [first, same_time];
    let expected = fx.matched(&run, &two).unwrap();
    assert_eq!(expected.zero_start.checkpoints.len(), 2);
    assert_eq!(
        expected.zero_start.time,
        Cut::Matched(expected.zero_start.checkpoints[1])
    );
    assert_eq!(
        expected.zero_start.attempted_training,
        Cut::BelowSpendFloor {
            last: expected.zero_start.checkpoints[1],
            floor: 98
        }
    );
    assert_eq!(
        fx.compare(
            &run,
            [&two, &[]],
            &run,
            [&[same_time, first], &[]],
            &mut unlimited()
        )
        .unwrap(),
        expected
    );

    for (gap, floor) in [(200, 98), (100, 99), (0, 100)] {
        let run = RunManifest {
            spend_gap_bps: gap,
            attempted_spend: 100,
            ..run
        };
        for spend in [floor - 1, floor, floor + 1, 99, 100, 101] {
            let item = Receipt {
                provider_spend: Some(spend - 1),
                ..first
            };
            let result = fx.matched(&run, &[item]).unwrap().zero_start;
            let point = result.checkpoints[0];
            assert_eq!(point.spend, spend);
            let expected = if spend > 100 {
                Cut::NoEligibleCheckpoint
            } else if spend < floor {
                Cut::BelowSpendFloor { last: point, floor }
            } else {
                Cut::Matched(point)
            };
            assert_eq!(result.total_compute, expected);
            assert_eq!(result.attempted_training, expected);
            assert_eq!(result.time, Cut::Matched(point));
        }
    }
    // A one-unit overshoot cannot displace an eligible checkpoint 2 units away.
    let at_floor = Receipt {
        provider_spend: Some(97),
        ..first
    };
    let beyond = Receipt {
        provider_spend: Some(2),
        ..same_time
    };
    let result = fx.matched(&run, &[at_floor, beyond]).unwrap().zero_start;
    assert_eq!(result.checkpoints[1].spend, 101);
    assert_eq!(result.total_compute, Cut::Matched(result.checkpoints[0]));

    let zero_cut = RunManifest {
        total_compute_cut: 0,
        attempted_spend: 0,
        ..run
    };
    let no_gpu = [DeviceUse { ticks: 0, ..DEVICE }];
    for (charge, matches) in [(0, true), (1, false)] {
        let item = Receipt {
            devices: &no_gpu,
            provider_spend: Some(charge),
            ..first
        };
        let result = fx.matched(&zero_cut, &[item]).unwrap().zero_start;
        assert_eq!(matches!(result.total_compute, Cut::Matched(_)), matches);
        assert_eq!(result.attempted_training, result.total_compute);
    }
    for gap in [199, 200, 201] {
        let result = fx.matched(
            &RunManifest {
                spend_gap_bps: gap,
                ..run
            },
            &[],
        );
        if gap <= 200 {
            result.unwrap();
        } else {
            assert!(matches!(result, Err(Error::Invalid("spend tolerance"))));
        }
    }
    for end in [run.end_ms - 1, run.end_ms, run.end_ms + 1] {
        let result = fx.matched(
            &run,
            &[Receipt {
                end_ms: end,
                ..first
            }],
        );
        if end <= run.end_ms {
            assert_eq!(result.unwrap().zero_start.checkpoints[0].elapsed_ms, end);
        } else {
            assert!(matches!(result, Err(Error::Invalid("receipt interval"))));
        }
    }
    for start in [run.time_cut_ms - 1, run.time_cut_ms, run.time_cut_ms + 1] {
        let continuation = Receipt {
            start_ms: start,
            end_ms: 12,
            continuation: true,
            ..first
        };
        let result = fx.matched(&run, &[continuation]);
        if start >= run.time_cut_ms {
            let result = result.unwrap().zero_start;
            assert_eq!(result.time, Cut::NoEligibleCheckpoint);
            assert_eq!(result.checkpoints[0].continuation_ms, 12 - start);
        } else {
            assert!(matches!(
                result,
                Err(Error::Invalid("continuation before time cut"))
            ));
        }
    }
}

fn attempted_boundaries(fx: &Fixture) {
    let run = fx.run();
    let within = |result: &Matches, allowed| {
        assert_eq!(
            result.attempted_training,
            if allowed {
                Cut::BelowSpendFloor {
                    last: result.checkpoints[0],
                    floor: 98,
                }
            } else {
                Cut::NoEligibleCheckpoint
            }
        );
    };
    for used in [4, 5, 6] {
        let devices = [DeviceUse {
            ticks: used,
            ..DEVICE
        }];
        let item = Receipt {
            devices: &devices,
            ..receipt(&run, false, 0, 0, 1)
        };
        let result = fx.matched(&run, &[item]).unwrap().zero_start;
        within(&result, used <= 5);
    }
    for used in [7, 8, 9] {
        let item = Receipt {
            cpu_core_ticks: used,
            ..receipt(&run, false, 0, 0, 1)
        };
        let result = fx.matched(&run, &[item]).unwrap().zero_start;
        within(&result, used <= 8);
    }
    for used in [97, 98, 99, 100] {
        let item = Receipt {
            provider_spend: Some(used - 1),
            ..receipt(&run, false, 0, 0, 1)
        };
        let result = fx.matched(&run, &[item]).unwrap().zero_start;
        assert_eq!(
            result.attempted_training,
            match used {
                97 => Cut::BelowSpendFloor {
                    last: result.checkpoints[0],
                    floor: 98,
                },
                98 | 99 => Cut::Matched(result.checkpoints[0]),
                _ => Cut::NoEligibleCheckpoint,
            }
        );
    }
    let run = RunManifest {
        attempted_exposure: Exposure {
            tokens: 2,
            passes: 2,
            provider_calls: 2,
            provider_tokens: 2,
            provider_spend: 2,
        },
        ..run
    };
    for used in [1, 2, 3] {
        let samples = [
            [Sample {
                tokens: used,
                ..SAMPLE
            }],
            [Sample {
                passes: used,
                ..SAMPLE
            }],
        ];
        let base = receipt(&run, false, 0, 0, 1);
        for item in [
            Receipt {
                samples: &samples[0],
                ..base
            },
            Receipt {
                samples: &samples[1],
                ..base
            },
            Receipt {
                provider_calls: u128::from(used),
                ..base
            },
            Receipt {
                provider_tokens: u128::from(used),
                ..base
            },
            Receipt {
                provider_spend: Some(u128::from(used)),
                ..base
            },
        ] {
            let result = fx.matched(&run, &[item]).unwrap().zero_start;
            within(&result, used <= 2);
        }
    }
    let first = Receipt {
        provider_calls: 1,
        ..receipt(&run, false, 0, 0, 1)
    };
    let failed = Receipt {
        provider_calls: 1,
        capture: None,
        outcome: Outcome::Failed,
        ..receipt(&run, false, 1, 1, 2)
    };
    let last = Receipt {
        provider_calls: 1,
        ..receipt(&run, false, 2, 2, 3)
    };
    let result = fx.matched(&run, &[first, failed, last]).unwrap().zero_start;
    within(&result, true);
    assert_eq!(result.checkpoints[1].exposure.provider_calls, 3);

    for used in [99, 100, 101] {
        let item = Receipt {
            provider_calls: used,
            ..receipt(&run, false, 0, 0, 1)
        };
        let actual = fx.matched(&run, &[item]);
        if used <= 100 {
            assert_eq!(
                actual.unwrap().zero_start.checkpoints[0]
                    .exposure
                    .provider_calls,
                used
            );
        } else {
            assert!(matches!(
                actual,
                Err(Error::Invalid("arm allowance exceeded"))
            ));
        }
    }
    for spend in [999, 1000, 1001] {
        let wide = RunManifest {
            exposure_ceiling: Exposure {
                provider_spend: 2000,
                ..EXPOSURE
            },
            ..run
        };
        let item = Receipt {
            provider_spend: Some(spend - 1),
            ..receipt(&wide, false, 0, 0, 1)
        };
        let actual = fx.matched(&wide, &[item]);
        if spend <= 1000 {
            assert_eq!(actual.unwrap().zero_start.checkpoints[0].spend, spend);
        } else {
            assert!(matches!(
                actual,
                Err(Error::Invalid("arm allowance exceeded"))
            ));
        }
    }
}

fn pricing_and_devices(fx: &Fixture) {
    let run = fx.run();
    let base = receipt(&run, false, 0, 0, 1);
    let unknown = [DeviceUse {
        class: id(64),
        ..DEVICE
    }];
    for devices in [&[][..], &unknown, &[DEVICE, DEVICE]] {
        assert!(matches!(
            fx.matched(&run, &[Receipt { devices, ..base }]),
            Err(Error::IncomparableDevice(_))
        ));
    }
    for billed in [0, 1, 2] {
        let devices = [DeviceUse {
            host_core_ticks: 2,
            separately_billed_host_core_ticks: billed,
            ..DEVICE
        }];
        let actual = fx.matched(
            &run,
            &[Receipt {
                devices: &devices,
                ..base
            }],
        );
        if billed == 0 {
            let capture = actual.unwrap().zero_start.checkpoints[0];
            assert_eq!(capture.spend, 1);
            assert_eq!(capture.cpu_core_ticks, 2);
        } else {
            assert!(
                matches!(actual, Err(Error::DuplicateBundledCharge(class)) if class == DEVICE.class)
            );
        }
    }

    let prices = [DevicePrice {
        host: HostPrice::Separate(Some(3)),
        ..PRICES[0]
    }];
    let separate = RunManifest {
        prices: Prices {
            devices: &prices,
            ..run.prices
        },
        ..run
    };
    for billed in [1, 2, 3] {
        let devices = [DeviceUse {
            host_core_ticks: 2,
            separately_billed_host_core_ticks: billed,
            ..DEVICE
        }];
        let actual = fx.matched(
            &separate,
            &[Receipt {
                devices: &devices,
                ..base
            }],
        );
        if billed == 2 {
            assert_eq!(actual.unwrap().zero_start.checkpoints[0].spend, 7);
        } else {
            assert!(matches!(
                actual,
                Err(Error::Invalid("incomplete host billing"))
            ));
        }
    }

    for prices in [
        Prices {
            cpu_core_tick: None,
            ..run.prices
        },
        Prices {
            reference_gpu_hour: 0,
            ..run.prices
        },
        Prices {
            unit: [0; 32],
            ..run.prices
        },
        Prices {
            devices: &[DevicePrice {
                per_tick: None,
                ..PRICES[0]
            }],
            ..run.prices
        },
        Prices {
            devices: &[DevicePrice {
                host: HostPrice::Separate(None),
                ..PRICES[0]
            }],
            ..run.prices
        },
    ] {
        assert!(matches!(
            fx.matched(&RunManifest { prices, ..run }, &[base]),
            Err(Error::MissingPrice)
        ));
    }
    for charge in [None, Some(0), Some(1)] {
        let result = fx.matched(
            &run,
            &[Receipt {
                provider_spend: charge,
                ..base
            }],
        );
        match charge {
            None => assert!(matches!(result, Err(Error::MissingPrice))),
            Some(amount) => assert_eq!(result.unwrap().zero_start.checkpoints[0].spend, amount + 1),
        }
    }
}

fn manifest_and_receipt_provenance(fx: &Fixture) {
    let run = fx.run();
    for claimed in [
        RunManifest {
            launch_release: id(99),
            ..run
        },
        RunManifest {
            tokenizer: id(99),
            ..run
        },
        RunManifest {
            inventory: id(99),
            ..run
        },
        RunManifest {
            allowed_samples: &[id(99)],
            ..run
        },
        RunManifest {
            access: id(99),
            ..run
        },
        RunManifest {
            environment: id(99),
            ..run
        },
        RunManifest {
            attempted_cpu_core_ticks: 9,
            ..run
        },
        RunManifest {
            spend_gap_bps: 199,
            ..run
        },
        RunManifest {
            zero_start: Arm {
                method: id(99),
                ..run.zero_start
            },
            ..run
        },
    ] {
        assert!(matches!(
            fx.compare(&run, [&[], &[]], &claimed, [&[], &[]], &mut unlimited()),
            Err(Error::ManifestDrift)
        ));
    }
    for (malformed, reason) in [
        (
            RunManifest {
                launch_release: id(99),
                ..run
            },
            "checked genesis release",
        ),
        (
            RunManifest {
                tokenizer: id(99),
                ..run
            },
            "tokenizer profile 0",
        ),
        (
            RunManifest {
                reference_review: id(0),
                ..run
            },
            "manifest provenance",
        ),
        (
            RunManifest {
                zero_start: Arm {
                    start_model: fx.ordinary.model_hash(),
                    ..run.zero_start
                },
                ..run
            },
            "positive-zero launch model",
        ),
        (
            RunManifest {
                ordinary_start: Arm {
                    start_model: fx.launch.release().point.model,
                    ..run.ordinary_start
                },
                ..run
            },
            "ordinary reference startup",
        ),
        (
            RunManifest {
                ordinary_start: Arm {
                    initial_optimizer_state: id(0),
                    ..run.ordinary_start
                },
                ..run
            },
            "startup provenance",
        ),
        (
            RunManifest {
                ordinary_start: Arm {
                    selection: Selection::ExamScore,
                    ..run.ordinary_start
                },
                ..run
            },
            "selection by exam score",
        ),
        (
            RunManifest {
                zero_start: Arm {
                    transferred_proposals: true,
                    ..run.zero_start
                },
                ..run
            },
            "transferred proposals",
        ),
        (
            RunManifest {
                contributor: isolation(30, &[id(20)]),
                ..run
            },
            "shared operator or access scope",
        ),
        (
            RunManifest {
                contributor: isolation(10, &[id(40)]),
                ..run
            },
            "shared private input",
        ),
        (
            RunManifest {
                contributor: isolation(10, &[id(80)]),
                ..run
            },
            "shared private input",
        ),
        (
            RunManifest {
                ordinary_start: Arm {
                    isolation: isolation(70, &[id(40)]),
                    ..run.ordinary_start
                },
                ..run
            },
            "shared private input",
        ),
        (
            RunManifest {
                allowed_samples: &[id(1), id(40)],
                ..run
            },
            "shared private input",
        ),
    ] {
        assert!(
            matches!(fx.matched(&malformed, &[]), Err(Error::Invalid(actual)) if actual == reason),
            "{reason}"
        );
    }

    let first = receipt(&run, false, 0, 0, 1);
    for (bad, reason) in [
        (
            Receipt {
                geometry: id(99),
                outcome: Outcome::Failed,
                capture: None,
                ..first
            },
            "receipt layout",
        ),
        (
            Receipt {
                operator: run.contributor.operator,
                ..first
            },
            "receipt provenance or optimizer continuity",
        ),
        (
            Receipt {
                provenance: id(0),
                ..first
            },
            "receipt provenance or optimizer continuity",
        ),
        (
            Receipt {
                optimizer_before: id(1),
                ..first
            },
            "receipt provenance or optimizer continuity",
        ),
        (
            Receipt {
                optimizer_after: id(0),
                ..first
            },
            "receipt provenance or optimizer continuity",
        ),
        (
            Receipt {
                selection: Selection::ExamScore,
                ..first
            },
            "selection by exam score",
        ),
        (
            Receipt {
                transferred_proposals: true,
                ..first
            },
            "transferred proposals",
        ),
        (
            Receipt {
                samples: &[Sample {
                    digest: id(99),
                    ..SAMPLE
                }],
                ..first
            },
            "sample access or usage",
        ),
        (
            Receipt {
                samples: &[Sample {
                    tokens: 0,
                    ..SAMPLE
                }],
                ..first
            },
            "sample access or usage",
        ),
        (
            Receipt {
                samples: &[Sample {
                    passes: 0,
                    ..SAMPLE
                }],
                ..first
            },
            "sample access or usage",
        ),
        (
            Receipt {
                outcome: Outcome::Failed,
                ..first
            },
            "checkpoint from failed or idle interval",
        ),
        (
            Receipt {
                outcome: Outcome::Idle,
                samples: &[SAMPLE],
                ..first
            },
            "training in idle interval",
        ),
    ] {
        assert!(
            matches!(fx.matched(&run, &[bad]), Err(Error::Invalid(actual)) if actual == reason),
            "{reason}"
        );
    }

    let second = receipt(&run, false, 1, 1, 2);
    let history = [first, second];
    for (delivery, divergent) in [
        (&history[..1], 1),
        (&[first, first][..], 0),
        (
            &[
                first,
                Receipt {
                    ordinal: 2,
                    ..second
                },
            ][..],
            2,
        ),
        (
            &[
                Receipt {
                    capture: Some(Capture {
                        model: fx.zero_changed.model_hash(),
                        gradient: Gradient::Zero,
                    }),
                    ..first
                },
                second,
            ][..],
            0,
        ),
        (
            &[
                Receipt {
                    provider_spend: Some(1),
                    ..first
                },
                second,
            ][..],
            0,
        ),
    ] {
        assert!(matches!(
            fx.compare(&run, [&history, &[]], &run, [delivery, &[]], &mut unlimited()),
            Err(Error::HistoryDrift { arm: 0, ordinal }) if ordinal == divergent
        ));
    }
    assert!(matches!(
        fx.matched(
            &run,
            &[
                first,
                Receipt {
                    start_ms: 0,
                    ..second
                }
            ]
        ),
        Err(Error::Invalid("receipt interval"))
    ));
    assert!(matches!(
        fx.matched(
            &run,
            &[
                first,
                Receipt {
                    optimizer_before: id(91),
                    ..second
                }
            ]
        ),
        Err(Error::Invalid("receipt provenance or optimizer continuity"))
    ));
}

fn write_checkpoint_fixture(path: &std::path::Path, bytes: &[u8]) {
    #[cfg(unix)]
    fs::write(path, bytes).unwrap();
    #[cfg(windows)]
    {
        let dir = Directory::open_private(path.parent().unwrap()).unwrap();
        let name = Name::native(path.file_name().unwrap()).unwrap();
        if let Some(stamp) = dir.probe(&name).unwrap() {
            use nacre_host::publish::{Entry, remove_entry};
            remove_entry(Entry::open(&dir, &name.to_os_string(), stamp.identity).unwrap()).unwrap();
        }
        dir.create_file(&name)
            .unwrap()
            .io()
            .write_all_at(0, bytes)
            .unwrap();
    }
}

fn checkpoint_files(fx: &Fixture) {
    let run = fx.run();
    let model = fx.zero_changed.model_hash();
    let item = Receipt {
        capture: Some(Capture {
            model,
            gradient: Gradient::Nonzero,
        }),
        ..receipt(&run, false, 0, 0, 1)
    };
    let stores = fx.scratch.stores();
    let [store, _] = &stores;
    let matched = |item: Receipt<'_>| {
        let histories = [std::slice::from_ref(&item), &[]];
        fx.compare_stores(&stores, &run, histories, &run, histories, &mut unlimited())
    };
    let changed_layout = Manifest::genesis(Profile::Nacre).unwrap();
    let changed_model = store.put_manifest(&changed_layout).unwrap();
    let path = store.manifest_path(model);
    let original = fs::read(&path).unwrap();
    #[cfg(windows)]
    {
        use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt};

        let scanner = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        assert!(matches!(matched(item), Err(Error::Busy)));
        drop(scanner);
        assert!(matched(item).is_ok());
    }
    let mut longer = original.clone();
    longer.push(0);
    for (bytes, valid) in [
        (&original[..original.len() - 1], false),
        (original.as_slice(), true),
        (longer.as_slice(), false),
    ] {
        write_checkpoint_fixture(&path, bytes);
        let actual = matched(item);
        if valid {
            assert_eq!(actual.unwrap().zero_start.checkpoints[0].model, model);
        } else {
            assert!(matches!(
                actual,
                Err(Error::Invalid("checkpoint layout or file length"))
            ));
        }
    }
    let alternate = Manifest::genesis(Profile::NacreTiny)
        .unwrap()
        .encode()
        .unwrap();
    assert_eq!(alternate.len(), original.len());
    write_checkpoint_fixture(&path, &alternate);
    assert!(matches!(
        matched(item),
        Err(Error::Invalid("substituted checkpoint model"))
    ));
    write_checkpoint_fixture(&path, &original);

    // A different canonical geometry is inadmissible even if its model ID is reviewed.
    assert_ne!(
        changed_layout.stats().encoded_bytes,
        fx.zero_changed.stats().encoded_bytes
    );
    let wrong = Receipt {
        capture: Some(Capture {
            model: changed_model,
            gradient: Gradient::Zero,
        }),
        ..item
    };
    assert!(matches!(
        matched(wrong),
        Err(Error::Invalid("checkpoint layout or file length"))
    ));

    let (&digest, &elements) = fx
        .zero_changed
        .fields()
        .iter()
        .find(|&(&digest, &elements)| digest != nacre_store::zero_hash(elements).unwrap())
        .unwrap();
    let chunk = store.chunk_path(digest);
    let raw = fs::read(&chunk).unwrap();
    assert_eq!(raw.len(), elements * 4);
    fs::remove_file(&chunk).unwrap();
    assert!(
        matches!(matched(item), Err(Error::Store(nacre_store::Error::Unavailable(id))) if id == digest)
    );
    write_checkpoint_fixture(&chunk, &vec![0; raw.len()]);
    assert!(
        matches!(matched(item), Err(Error::Store(nacre_store::Error::Unavailable(id))) if id == digest)
    );
    write_checkpoint_fixture(&chunk, &raw);
    assert_eq!(
        matched(item).unwrap().zero_start.checkpoints[0].model,
        model
    );
}

const RESOURCES: [Resource; 5] = [
    Resource::Manifest,
    Resource::Samples,
    Resource::History,
    Resource::Files,
    Resource::Comparisons,
];

fn limited(resource: Resource, units: u128) -> Budget {
    let mut limits = [u128::MAX; 5];
    limits[RESOURCES.iter().position(|&item| item == resource).unwrap()] = units;
    let [manifest, sample, history, file, comparisons] = limits;
    Budget::new(manifest, sample, history, file, comparisons)
}

fn budget_boundaries(fx: &Fixture) {
    let run = fx.run();
    let zero = timeline(fx, &run, false);
    let ordinary = timeline(fx, &run, true);
    let histories = [&zero[..], &ordinary[..]];
    let compare = |budget: &mut Budget| fx.compare(&run, histories, &run, histories, budget);
    let mut measured = unlimited();
    let expected = compare(&mut measured).unwrap();
    let model_files = |manifest: &Manifest| {
        manifest.stats().encoded_bytes
            + manifest
                .fields()
                .iter()
                .filter(|&(&digest, &size)| digest != nacre_store::zero_hash(size).unwrap())
                .map(|(_, &size)| size as u128 * 4)
                .sum::<u128>()
    };
    let demands = RESOURCES.map(|kind| u128::MAX - measured.remaining(kind));
    assert_eq!(demands[0], 14 + 11 * fx.zero_changed.stats().encoded_bytes);
    assert_eq!(demands[1], 2);
    assert_eq!(demands[2], 28);
    assert_eq!(
        demands[3],
        4 * model_files(&fx.zero_changed)
            + 2 * model_files(&fx.ordinary)
            + 4 * model_files(&fx.ordinary_changed)
    );
    for (kind, demand) in RESOURCES.into_iter().zip(demands) {
        for available in [demand - 1, demand, demand + 1] {
            let mut budget = limited(kind, available);
            let actual = compare(&mut budget);
            if available < demand {
                assert!(
                    matches!(actual, Err(Error::Budget(resource)) if resource == kind),
                    "{kind:?}"
                );
                assert!(budget.remaining(kind) < available, "{kind:?}");
            } else {
                assert_eq!(actual.unwrap(), expected);
                assert_eq!(budget.remaining(kind), available - demand);
            }
        }
        let mut budget = limited(kind, demand * 2 - 1);
        assert_eq!(compare(&mut budget).unwrap(), expected);
        assert_eq!(budget.remaining(kind), demand - 1);
        assert!(matches!(compare(&mut budget), Err(Error::Budget(resource)) if resource == kind));
        assert_eq!(compare(&mut limited(kind, demand)).unwrap(), expected);

        let mut mathematical = unlimited();
        assert!(matches!(
            mathematical.charge(kind, u128::MAX, 2),
            Err(Error::Overflow)
        ));
        assert_eq!(mathematical.remaining(kind), u128::MAX);
        mathematical.charge(kind, 0, u128::MAX).unwrap();
        mathematical.charge(kind, u128::MAX, 1).unwrap();
        assert_eq!(mathematical.remaining(kind), 0);
        assert!(
            matches!(mathematical.charge(kind, 1, 1), Err(Error::Budget(resource)) if resource == kind)
        );
    }

    let wide = RunManifest {
        compute_ceiling: u128::MAX,
        total_compute_cut: u128::MAX,
        exposure_ceiling: Exposure {
            provider_spend: u128::MAX,
            ..EXPOSURE
        },
        ..run
    };
    let no_gpu = [DeviceUse { ticks: 0, ..DEVICE }];
    let maximum = Receipt {
        devices: &no_gpu,
        provider_spend: Some(u128::MAX),
        ..receipt(&wide, false, 0, 0, 1)
    };
    let at_max = fx.matched(&wide, &[maximum]).unwrap().zero_start;
    assert_eq!(at_max.total_compute, Cut::Matched(at_max.checkpoints[0]));
    let after_max = Receipt {
        devices: &no_gpu,
        provider_spend: Some(1),
        ..receipt(&wide, false, 1, 1, 1)
    };
    assert!(matches!(
        fx.matched(&wide, &[maximum, after_max]),
        Err(Error::Overflow)
    ));
    let prices = [DevicePrice {
        per_tick: Some(2),
        ..PRICES[0]
    }];
    let costly = RunManifest {
        prices: Prices {
            devices: &prices,
            ..wide.prices
        },
        ..wide
    };
    let device = [DeviceUse {
        ticks: u128::MAX,
        ..DEVICE
    }];
    assert!(matches!(
        fx.matched(
            &costly,
            &[Receipt {
                devices: &device,
                ..maximum
            }]
        ),
        Err(Error::Overflow)
    ));

    let large: Vec<_> = (0..513)
        .map(|ordinal| Receipt {
            devices: &no_gpu,
            samples: &[SAMPLE],
            ..receipt(&run, false, ordinal, 0, 0)
        })
        .collect();
    let wide = RunManifest {
        exposure_ceiling: Exposure {
            tokens: 513,
            passes: 513,
            ..EXPOSURE
        },
        ..run
    };
    let replay = |allowance| {
        fx.compare(
            &wide,
            [&large, &[]],
            &wide,
            [&large, &[]],
            &mut limited(Resource::Samples, allowance),
        )
    };
    assert!(matches!(replay(512), Err(Error::Budget(Resource::Samples))));
    let sufficient = replay(513).unwrap();
    assert_eq!(sufficient.zero_start.checkpoints.len(), 513);
    assert_eq!(replay(514).unwrap(), sufficient);
}

#[test]
fn pilot_control_three_cuts() {
    let fixture = Fixture::new();
    reopen_three_cuts(&fixture);
    time_and_spend_boundaries(&fixture);
    attempted_boundaries(&fixture);
    pricing_and_devices(&fixture);
    manifest_and_receipt_provenance(&fixture);
    budget_boundaries(&fixture);
    checkpoint_files(&fixture);
}
