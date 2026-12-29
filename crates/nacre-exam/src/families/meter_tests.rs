use std::{
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use nacre_codec::Hash;
use nacre_rules::{
    ParameterTable,
    outcome::{OutcomeDraw, Plan},
};
use nacre_text::Tokenizer;

use super::{
    BuildUsage, Counters, GENERATED_KIND, Job, StageUsage, TurnInput, Verdict, WorkLimits,
    api::test_support::{RuleJobs, base_receipt, shadow_registry},
    build, history,
};

fn scratch(stage: StageUsage) -> [usize; 2] {
    [stage.arithmetic_cells, stage.scalar_visits as usize]
}

fn within_limits(family: u64, build: BuildUsage, check: StageUsage) {
    let limits = WorkLimits::for_family(family);
    assert!(build.draws.words < limits.words);
    assert!(build.draws.swap_entries < limits.swap_entries);
    for usage in [build.stage, check] {
        assert!(
            limits
                .arithmetic_cells
                .is_none_or(|cap| usage.arithmetic_cells < cap)
        );
        assert!(
            limits
                .scalar_visits
                .is_none_or(|cap| usage.scalar_visits < cap)
        );
    }
}

fn sweep(seed: Hash) {
    let seed_label = seed
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let reference = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../reference/py");
    let tokenizer = PathBuf::from(
        std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("NACRE_TEXT_TOKENIZER_DIR"),
    );
    let tokenizer = Tokenizer::load(&tokenizer).unwrap();
    let python = std::env::var_os("NACRE_TEST_PYTHON").unwrap_or_else(|| "python3".into());
    let mut child = Command::new(python)
        .args(["-B", "cross_node_meters.py", &seed_label])
        .current_dir(reference)
        .stdout(Stdio::piped())
        .spawn()
        .expect("start the Python meter sweep");
    let mut lines = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map(|line| {
            line.unwrap()
                .split_ascii_whitespace()
                .map(|field| field.parse::<usize>().unwrap())
                .collect::<Vec<_>>()
        });

    let registry = shadow_registry();
    let base = base_receipt(seed);
    let parameters = ParameterTable::active();
    // Per family: words, swaps, build cells/visits, "0" check cells/visits,
    // and successful witness check cells/visits.
    let mut peaks = [[0; 8]; 32];
    let mut jobs = 0;
    for level in 0..=7 {
        let scale = if level == 0 { 1 } else { 2 };
        let plan = Plan::new(&registry, scale, vec![level; 32]).unwrap();
        let draw = OutcomeDraw {
            base: base.clone(),
            plan,
        };
        let source = RuleJobs::new(
            &registry,
            &draw,
            &base,
            &draw.plan,
            &parameters,
            [u128::MAX; 2],
        )
        .unwrap();
        for band in source.schedule().bands() {
            let family = band.family().id;
            let peak = &mut peaks[family as usize];
            for ordinal in 0..band.quota() {
                let position = band.first() + u64::from(ordinal);
                let job = Job::validate(&source, position, GENERATED_KIND, ordinal).unwrap();
                let at =
                    format!("seed {seed_label} family {family} level {level} ordinal {ordinal}");
                let mut usage = BuildUsage::default();
                let (_, attempt) = build(&job, &mut usage).unwrap();
                let mut check = StageUsage::default();
                attempt
                    .check_turn(TurnInput::Answer("0"), &mut check)
                    .unwrap();
                let values = [
                    usage.draws.words as usize,
                    usage.draws.swap_entries,
                    usage.stage.arithmetic_cells,
                    usage.stage.scalar_visits as usize,
                    check.arithmetic_cells,
                    check.scalar_visits as usize,
                ];
                let row = lines.next().unwrap();
                assert_eq!(row[0], position as usize, "{at}: position");
                assert_eq!(
                    row[1..],
                    values,
                    "{at}: words, swaps, build cells/visits, check cells/visits"
                );
                within_limits(family, usage, check);
                for (maximum, value) in peak.iter_mut().zip(values) {
                    *maximum = (*maximum).max(value);
                }
                jobs += 1;

                if ordinal == 0 {
                    let row = lines.next().unwrap();
                    let ids = row[2..]
                        .iter()
                        .map(|&id| u32::try_from(id).unwrap())
                        .collect::<Vec<_>>();
                    let mut counters = Counters::default();
                    let verdict =
                        history::replay(&job, &tokenizer, &ids, Verdict::Pass, &mut counters)
                            .unwrap();
                    assert_eq!(verdict, Verdict::Pass, "{at}: witness");
                    assert_eq!(
                        row[..2],
                        scratch(counters.check),
                        "{at}: witness check cells/visits"
                    );
                    within_limits(family, counters.build, counters.check);
                    for (maximum, value) in peak[6..].iter_mut().zip(scratch(counters.check)) {
                        *maximum = (*maximum).max(value);
                    }
                }
            }
        }
    }
    assert!(lines.next().is_none());
    assert!(child.wait().unwrap().success());
    assert_eq!(jobs, 8_400);
    for (family, peak) in peaks.into_iter().enumerate() {
        eprintln!(
            "meter seed {} family {family} peaks {peak:?}",
            &seed_label[..8]
        );
    }
}

#[test]
#[ignore = "requires NACRE_TEST_PYTHON and NACRE_TOKENIZER_JSON"]
fn meter_zero_seed() {
    sweep([0; 32]);
}

#[test]
#[ignore = "requires NACRE_TEST_PYTHON and NACRE_TOKENIZER_JSON"]
fn meter_ff_seed() {
    sweep([255; 32]);
}

#[test]
#[ignore = "requires NACRE_TEST_PYTHON and NACRE_TOKENIZER_JSON"]
fn meter_counting_seed() {
    sweep(std::array::from_fn(|i| i as u8));
}
