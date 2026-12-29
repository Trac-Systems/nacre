#[path = "../src/pilot.rs"]
mod pilot;

use std::{
    fs::{self, File, OpenOptions},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

use nacre_codec::{Decode, Encode, Hash};
use nacre_host::{Budget, Capacity, publish};
use nacre_order::OrderParameters;
use pilot::{
    ASSIGNMENTS, Action, Boundary, Calendar, DATA_GRACE, Decision, ELAPSED_CAP, Error, Journal,
    Limits, MEMORY_BYTES, Meter, Outcome, Pace, Plan, RECORD_BYTES, Reconciliation, ResultClass,
    Role, Stop, Usage, journal_end, work_only, write_metered,
};

const RELEASE: u64 = 10_000;
const LIMITS: Limits = Limits {
    bytes: u64::MAX,
    records: u64::MAX,
};
const METER: Meter = Meter {
    read: u64::MAX,
    write: u64::MAX,
    visits: u64::MAX,
};

fn id(n: u64) -> Hash {
    let mut id = [1; 32];
    id[..8].copy_from_slice(&n.to_le_bytes());
    id
}

fn plan() -> Plan {
    Plan {
        run: id(1),
        genesis: id(0),
        released: RELEASE,
        roles: [0, 2, 3, 1, 4, 5],
        pace: Pace::Target,
        process_seconds: 900,
        meter: Usage {
            operations: 16,
            requests: 4,
            tokens: 32_768,
            currency: 50,
            gpu_seconds: 900,
            fees: 500_000,
        },
    }
}

fn calendar(plan: Plan) -> Calendar {
    Calendar::new(plan, OrderParameters::default()).unwrap()
}

fn host(bytes: u64, workers: NonZeroUsize) -> Budget {
    Budget::new(move || {
        Ok(Capacity {
            parallelism: workers,
            available_bytes: bytes,
            byte_limit: bytes,
        })
    })
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "nacre-calendar-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Relaxed),
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("calendar scratch: {error}"),
            }
        }
    }

    fn file(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        File::create_new(&path).unwrap().sync_all().unwrap();
        let parent = publish::Directory::open(&self.0).unwrap();
        publish::sync_directory(&parent).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove calendar scratch");
    }
}

fn open(path: &Path) -> File {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap()
}

fn journal(path: &Path, plan: Plan) -> Journal {
    let mut meter = METER;
    Journal::open(
        open(path),
        calendar(plan),
        LIMITS,
        &mut meter,
        &host(u64::MAX, NonZeroUsize::MIN),
    )
    .unwrap()
}

struct Run {
    journal: Journal,
    now: u64,
    meter: Meter,
    path: PathBuf,
    plan: Plan,
}

impl Run {
    fn new(scratch: &Scratch, name: &str, plan: Plan) -> Self {
        let path = scratch.file(name);
        Self {
            journal: journal(&path, plan),
            meter: METER,
            now: RELEASE,
            path,
            plan,
        }
    }

    fn restart(self) -> Self {
        drop(self.journal);
        Self {
            journal: journal(&self.path, self.plan),
            ..self
        }
    }

    fn record(&mut self, action: Action) -> Result<Decision, Error> {
        self.journal.record(|| self.now, action, &mut self.meter)
    }

    fn event(&mut self, action: Action) -> Decision {
        self.record(action).unwrap()
    }

    fn through(&mut self, target: u64) {
        let current = self.journal.progress().height;
        assert!(target >= current);
        for height in current + 1..=target {
            assert_ne!(
                self.event(Action::CheckedBlock {
                    height,
                    tip: id(height),
                    reset: false
                }),
                Decision::Blocked
            );
        }
        assert_eq!(self.journal.progress().height, target);
    }

    fn offer(
        &mut self,
        index: u8,
        anchor: Hash,
        funded: bool,
        fee: u64,
    ) -> Result<Decision, Error> {
        self.record(Action::Enroll {
            index,
            prepared_anchor: anchor,
            funded,
            fee,
            deadline: self.now + self.plan.process_seconds,
        })
    }

    fn enroll(&mut self, index: u8) {
        let a = 7 + 24 * u64::from(index);
        self.through(a);
        let turn = self.journal.turn(usize::from(index)).unwrap();
        let trial = calendar(self.plan)
            .assignment(usize::from(index), turn.last_reset)
            .unwrap()
            .trial;
        let fee = if work_only(trial) { 0 } else { 1000 };
        assert_eq!(
            self.offer(index, id(a - 1), true, fee).unwrap(),
            Decision::Turn(Outcome::Enrolled)
        );
    }

    fn draw(&mut self, index: u8, expose: bool) {
        self.through(13 + 24 * u64::from(index));
        let draw = id(3000 + u64::from(index));
        self.event(Action::CheckedDraw { index, draw });
        if expose {
            self.event(Action::Exposure { index, draw });
        }
    }

    fn compare(&mut self, index: u8) {
        self.enroll(index);
        self.draw(index, true);
        let b = 24 * (1 + u64::from(index));
        self.through(b - 1);
        self.event(Action::Compared(index));
        self.through(b);
        assert_eq!(
            self.journal.turn(usize::from(index)).unwrap().outcome,
            Outcome::Compared
        );
    }

    fn reconcile(&mut self, height: u64) {
        self.through(height);
        assert_eq!(
            self.event(Action::Review(Some(reconciliation()))),
            Decision::Reviewed(height)
        );
    }
}

fn reconciliation() -> Reconciliation {
    Reconciliation {
        producer: id(9999),
        follower: id(9999),
        complete: true,
    }
}

fn schedule() {
    let cal = calendar(plan());
    let mut roles = [0; 6];
    for index in 0..ASSIGNMENTS + 1 {
        if index == ASSIGNMENTS {
            assert!(matches!(
                cal.assignment(index, 0),
                Err(Error::Invalid("assignment index"))
            ));
            break;
        }
        let assignment = cal.assignment(index, 0).unwrap();
        let h = assignment.trial;
        assert_eq!(
            (h.a, h.c, h.s, h.f, h.b),
            (
                7 + 24 * index as u64,
                8 + 24 * index as u64,
                11 + 24 * index as u64,
                14 + 24 * index as u64,
                24 + 24 * index as u64,
            )
        );
        assert_eq!(h.a - 1, 6 + 24 * index as u64);
        for (height, expected) in [
            (h.a - 1, false),
            (h.a, true),
            (h.a + 1, true),
            (h.c + 1, false),
        ] {
            assert_eq!(h.registers(height), expected);
        }
        for (height, expected) in [(h.c, false), (h.c + 1, true), (h.s - 1, true), (h.s, false)] {
            assert_eq!(h.opens(height), expected);
        }
        for (height, expected) in [(h.b - 1, false), (h.b, true), (h.b + 1, false)] {
            assert_eq!(h.can_improve(height), expected);
        }
        let role = match assignment.role {
            Role::Script(n) => usize::from(n),
            Role::Outside(n) => usize::from(n) + 2,
        };
        assert_eq!(role, usize::from(plan().roles[(index % 6 + index / 6) % 6]));
        roles[role] += 1;
    }
    assert_eq!(roles, [14; 6]);
    assert_eq!(roles[..2].iter().sum::<u64>(), 28);
    assert_eq!(roles[2..].iter().sum::<u64>(), 56);
    let last = cal.assignment(83, 0).unwrap().trial;
    assert_eq!((last.a, last.b), (1999, 2016));

    let plan_bytes = plan().encode_to_vec();
    let last_slot = 2 * size_of::<Hash>() + size_of::<u64>() + 5;
    for (count, encoded) in [
        (
            5,
            [&plan_bytes[..last_slot], &plan_bytes[last_slot + 1..]].concat(),
        ),
        (6, plan_bytes.clone()),
        (
            7,
            [&plan_bytes[..last_slot], &[6], &plan_bytes[last_slot..]].concat(),
        ),
    ] {
        assert_eq!(Plan::decode_exact(&encoded).is_ok(), count == 6);
    }
    for count in [5, 6, 7] {
        let mut candidate = plan();
        // Exercise the fixed six-slot validation with one missing or
        // repeated identity. The wire shape has exactly six slots.
        candidate.roles[5] = match count {
            5 => 4,
            6 => 5,
            7 => 6,
            _ => unreachable!(),
        };
        assert_eq!(
            Calendar::new(candidate, OrderParameters::default()).is_ok(),
            count == 6
        );
    }
    for (slots, scripted) in [
        ([0, 2, 3, 5, 4, 6], 1),
        (plan().roles, 2),
        ([0, 2, 1, 3, 0, 4], 3),
    ] {
        let mut candidate = plan();
        candidate.roles = slots;
        assert_eq!(slots.iter().filter(|role| **role < 2).count(), scripted);
        assert_eq!(
            Calendar::new(candidate, OrderParameters::default()).is_ok(),
            scripted == 2
        );
    }
    let mut adjacent = plan();
    adjacent.roles = [0, 2, 3, 4, 5, 1];
    assert!(matches!(
        Calendar::new(adjacent, OrderParameters::default()),
        Err(Error::Invalid("adjacent scripts"))
    ));
    let mut bad_parameters = OrderParameters::default();
    bad_parameters = bad_parameters.with_values(&[(7, "FreeTrial", 4)]).unwrap();
    assert!(matches!(
        Calendar::new(plan(), bad_parameters),
        Err(Error::Invalid("fixed calendar parameters"))
    ));

    // No learning result is required for either ordinary trial to exist.
    let first = cal.ordinary(1, 0).unwrap();
    let next = cal.ordinary(2, 0).unwrap();
    assert!(first.registers(2) && next.registers(2));
    assert!(first.opens(4) && next.opens(4));
    assert_eq!(
        (first.s, next.s, first.f, next.f, first.b, next.b),
        (5, 6, 8, 9, 18, 19)
    );
    assert!(first.can_improve(18) && next.can_improve(19));
    assert_eq!(cal.ordinary(2, 0).unwrap(), next);
    assert!(cal.ordinary(0, 0).is_err());
    assert!(cal.ordinary(1, 1).is_err());
    for start in [u64::MAX - 118, u64::MAX - 117, u64::MAX - 116] {
        assert_eq!(cal.ordinary(start, 0).is_ok(), start <= u64::MAX - 117);
    }
    for a in [99, 100, 101] {
        assert_eq!(work_only(cal.ordinary(a, a - 1).unwrap()), a <= 100);
    }
    for j in [2, 3, 4] {
        let trial = cal.ordinary(103, 102 - 18 * j).unwrap();
        assert_eq!(trial.j, j);
        assert_eq!(work_only(trial), j >= 3);
    }
}

fn turns(scratch: &Scratch) {
    for height in [6, 7, 8, 9] {
        let mut run = Run::new(scratch, &format!("register-{height}"), plan());
        run.through(height);
        let result = run.offer(0, id(6), true, 0);
        if matches!(height, 7 | 8) {
            assert_eq!(result.unwrap(), Decision::Turn(Outcome::Enrolled));
            assert!(matches!(
                run.offer(0, id(6), true, 0),
                Err(Error::Invalid(_))
            ));
        } else {
            assert!(matches!(
                result,
                Err(Error::Invalid("scheduled registration window"))
            ));
            assert_eq!(
                run.journal.turn(0).unwrap().outcome,
                if height == 9 {
                    Outcome::Missed
                } else {
                    Outcome::Scheduled
                }
            );
        }
    }

    let mut run = Run::new(scratch, "outcomes", plan());
    run.through(7);
    assert_eq!(
        run.offer(0, id(5), true, 0).unwrap(),
        Decision::Turn(Outcome::ChangedAnchor)
    );
    assert!(matches!(
        run.offer(0, id(6), true, 0),
        Err(Error::Invalid(_))
    ));
    run.enroll(1);
    run.through(48);
    assert_eq!(run.journal.turn(1).unwrap().outcome, Outcome::DelayBackup);
    run.enroll(2);
    run.draw(2, false);
    run.through(72);
    assert_eq!(
        run.journal.turn(2).unwrap().outcome,
        Outcome::WithheldBackup
    );
    run.enroll(3);
    run.draw(3, true);
    run.through(96);
    assert_eq!(
        run.journal.turn(3).unwrap().outcome,
        Outcome::PreparationBackup
    );

    run.through(101);
    run.event(Action::CheckedBlock {
        height: 102,
        tip: id(102),
        reset: true,
    });
    run.through(103);
    assert_eq!(
        run.offer(4, id(102), false, 1000).unwrap(),
        Decision::Turn(Outcome::Unfunded)
    );
    assert!(matches!(
        run.offer(4, id(102), true, 1000),
        Err(Error::Invalid(_))
    ));
    assert_eq!(run.journal.progress().fees, 0);
    run.enroll(5);
    run.draw(5, true);
    let before = run.journal.progress();
    let turn = run.journal.turn(5).unwrap();
    assert_eq!(
        (before.pending, before.fees, before.exposures),
        (Some(5), 1000, 2)
    );
    assert_eq!(
        run.event(Action::Alarm(Stop::ProductAlarm)),
        Decision::Stopped(Stop::ProductAlarm)
    );
    let mut run = run.restart();
    assert_eq!(run.journal.turn(5).unwrap(), turn);
    assert_eq!(run.journal.progress().pending, Some(5));
    assert_eq!(
        run.event(Action::Use {
            index: 5,
            demand: Usage::default()
        }),
        Decision::Blocked
    );
    run.through(144);
    assert_eq!(
        run.journal.turn(5).unwrap().outcome,
        Outcome::PreparationBackup
    );
    assert_eq!(
        (
            run.journal.progress().pending,
            run.journal.progress().fees,
            run.journal.progress().exposures
        ),
        (None, 1000, 2)
    );
    assert_eq!(run.event(Action::Review(None)), Decision::Reviewed(144));
    assert_eq!(run.journal.progress().stop, Some(Stop::ProductAlarm));
    run.reconcile(168);
    run.reconcile(312);
    run.through(432);
    run.event(Action::Review(None));
    run.through(2041);
    assert_eq!(run.journal.turn(83).unwrap().outcome, Outcome::Missed);
    assert!(matches!(
        run.journal.turn(84),
        Err(Error::Invalid("assignment index"))
    ));
}

fn draws_and_deadlines(scratch: &Scratch) {
    for (height, accepted) in [
        (12, false),
        (13, true),
        (14, true),
        (22, true),
        (23, true),
        (24, false),
        (25, false),
    ] {
        let mut run = Run::new(scratch, &format!("draw-{height}"), plan());
        run.enroll(0);
        run.through(height);
        let draw = id(3000);
        assert_eq!(
            run.record(Action::CheckedDraw { index: 0, draw }).is_ok(),
            accepted
        );
        assert!(matches!(
            run.record(Action::Exposure {
                index: 0,
                draw: id(3001)
            }),
            Err(Error::Invalid(_))
        ));
        assert_eq!(
            run.record(Action::Exposure { index: 0, draw }).is_ok(),
            accepted
        );
        assert!(matches!(
            run.record(Action::Exposure { index: 0, draw }),
            Err(Error::Invalid(_))
        ));
    }
    for (pace, draw_cap, prep_cap) in [(Pace::Target, 4200, 480), (Pace::LearningOnly, 2400, 3000)]
    {
        for elapsed in [draw_cap - 1, draw_cap, draw_cap + 1] {
            let mut run = Run::new(
                scratch,
                &format!("delay-{pace:?}-{elapsed}"),
                Plan { pace, ..plan() },
            );
            run.enroll(0);
            run.through(11);
            run.now += elapsed;
            run.through(13);
            let draw = id(3000);
            assert_eq!(
                run.record(Action::CheckedDraw { index: 0, draw }).is_ok(),
                elapsed <= draw_cap
            );
            run.through(24);
            assert_eq!(
                run.journal.turn(0).unwrap().outcome,
                if elapsed <= draw_cap {
                    Outcome::WithheldBackup
                } else {
                    Outcome::DelayBackup
                }
            );
        }
        for elapsed in [prep_cap - 1, prep_cap, prep_cap + 1] {
            let mut run = Run::new(
                scratch,
                &format!("prep-{pace:?}-{elapsed}"),
                Plan { pace, ..plan() },
            );
            run.enroll(0);
            run.draw(0, true);
            run.through(22);
            assert!(matches!(
                run.record(Action::Compared(0)),
                Err(Error::Invalid(_))
            ));
            run.through(23);
            run.now += elapsed;
            run.event(Action::Compared(0));
            run.through(24);
            assert_eq!(
                run.journal.turn(0).unwrap().outcome,
                if elapsed <= prep_cap {
                    Outcome::Compared
                } else {
                    Outcome::PreparationBackup
                }
            );
        }
    }
}

fn early_review(scratch: &Scratch) {
    for comparisons in [3, 4, 5] {
        let mut run = Run::new(scratch, &format!("early-{comparisons}"), plan());
        for index in 0..comparisons {
            run.compare(index);
        }
        run.through(143);
        assert!(matches!(
            run.record(Action::Review(None)),
            Err(Error::Invalid("review height"))
        ));
        run.through(144);
        assert_eq!(
            run.event(Action::Review(None)),
            if comparisons < 4 {
                Decision::Stopped(Stop::InsufficientExecution)
            } else {
                Decision::Reviewed(144)
            }
        );
        run.through(145);
        assert!(matches!(
            run.record(Action::Review(None)),
            Err(Error::Invalid("review height"))
        ));
        assert_eq!(run.journal.progress().comparisons, u64::from(comparisons));
    }
    let mut late = Run::new(scratch, "missed-review", plan());
    late.through(145);
    assert_eq!(late.journal.progress().stop, Some(Stop::MissedReview));

    for height in [168, 312] {
        for check in [
            reconciliation(),
            Reconciliation {
                follower: id(1),
                ..reconciliation()
            },
            Reconciliation {
                complete: false,
                ..reconciliation()
            },
            Reconciliation {
                producer: [0; 32],
                follower: [0; 32],
                complete: true,
            },
        ] {
            let mut run = Run::new(
                scratch,
                &format!(
                    "join-{height}-{}-{}-{}",
                    check.producer[0], check.follower[0], check.complete
                ),
                plan(),
            );
            for index in 0..4 {
                run.compare(index);
            }
            run.through(144);
            run.event(Action::Review(None));
            if height == 312 {
                run.reconcile(168);
            }
            run.through(height - 1);
            assert!(matches!(
                run.record(Action::Review(Some(check))),
                Err(Error::Invalid("review height"))
            ));
            run.through(height);
            assert!(matches!(
                run.record(Action::Review(None)),
                Err(Error::Invalid("review evidence"))
            ));
            assert_eq!(
                run.event(Action::Review(Some(check))),
                if check == reconciliation() {
                    Decision::Reviewed(height)
                } else {
                    Decision::Stopped(Stop::Reconciliation)
                }
            );
            run.through(height + 1);
            assert!(matches!(
                run.record(Action::Review(Some(check))),
                Err(Error::Invalid("review height"))
            ));
        }
    }
}

fn learning_review(scratch: &Scratch) {
    for comparisons in [11, 12, 13] {
        for positive in [false, true] {
            let mut run = Run::new(
                scratch,
                &format!("learning-{comparisons}-{positive}"),
                plan(),
            );
            run.compare(0);
            run.enroll(1);
            run.draw(1, true);
            run.through(47);
            assert!(matches!(
                run.record(Action::PinnedPositive(0)),
                Err(Error::Invalid(_))
            ));
            run.event(Action::Compared(1));
            run.through(48);
            if positive {
                assert_eq!(
                    run.event(Action::PinnedPositive(0)),
                    Decision::Turn(Outcome::Compared)
                );
            }
            for index in 2..6 {
                run.compare(index);
            }
            assert_eq!(run.event(Action::Review(None)), Decision::Reviewed(144));
            run.reconcile(168);
            for index in 7..comparisons + 1 {
                run.compare(index);
                if index == 12 {
                    run.reconcile(312);
                }
            }
            if run.journal.progress().height < 312 {
                run.reconcile(312);
            }
            run.through(407);
            run.through(408);
            assert_eq!(
                run.journal.progress().comparisons_due,
                u64::from(comparisons)
            );
            // A new completion landing at 432 never fills the earlier quota.
            run.compare(17);
            assert_eq!(
                run.journal.progress().comparisons_due,
                u64::from(comparisons)
            );
            assert_eq!(run.journal.progress().pinned_positive, u64::from(positive));
            let expected = match (comparisons, positive) {
                (11, _) => Some((
                    Stop::InsufficientExecution,
                    ResultClass::InsufficientExecution,
                )),
                (_, false) => Some((Stop::NoGain, ResultClass::NoGain)),
                (_, true) => None,
            };
            assert_eq!(
                run.event(Action::Review(None)),
                expected.map_or(Decision::Reviewed(432), |(stop, _)| Decision::Stopped(stop))
            );
            assert_eq!(
                run.journal.progress().stop.map(|stop| (stop, stop.class())),
                expected
            );
            run.through(433);
            assert!(matches!(
                run.record(Action::Review(None)),
                Err(Error::Invalid("review height"))
            ));
            if comparisons == 12 && positive {
                run.through(1998);
                assert!(matches!(
                    run.offer(83, id(1998), true, 0),
                    Err(Error::Invalid(_))
                ));
                run.through(2000);
                assert_eq!(
                    run.offer(83, id(1998), true, 0).unwrap(),
                    Decision::Turn(Outcome::Enrolled)
                );
                run.draw(83, true);
                run.through(2015);
                run.event(Action::Compared(83));
                run.through(2016);
                assert_eq!(run.journal.turn(83).unwrap().outcome, Outcome::Compared);
                for height in [2017, 2039, 2040, 2041] {
                    run.through(height);
                    assert!(matches!(
                        run.offer(84, id(height - 1), true, 0),
                        Err(Error::Invalid("assignment index"))
                    ));
                    assert!(matches!(
                        run.offer(83, id(1998), true, 0),
                        Err(Error::Invalid("scheduled registration window"))
                    ));
                }
            }
        }
    }
}

fn comparison_cut(scratch: &Scratch) {
    for height in [407, 408, 409] {
        let mut run = Run::new(scratch, &format!("due-{height}"), plan());
        for index in 0..4 {
            run.compare(index);
        }
        run.through(144);
        run.event(Action::Review(None));
        run.reconcile(168);
        run.reconcile(312);
        run.enroll(16);
        run.draw(16, true);
        run.through(height);
        run.event(Action::Compared(16));
        assert_eq!(run.journal.progress().comparisons, 5);
        assert_eq!(
            run.journal.progress().comparisons_due,
            if height <= 408 { 5 } else { 4 }
        );
        if height == 407 {
            run.through(431);
            assert!(matches!(
                run.record(Action::PinnedPositive(16)),
                Err(Error::Invalid(_))
            ));
            run.through(432);
            assert_eq!(
                run.event(Action::PinnedPositive(16)),
                Decision::Turn(Outcome::Compared)
            );
            run.through(433);
            assert!(matches!(
                run.record(Action::PinnedPositive(16)),
                Err(Error::Invalid(_))
            ));
        }
    }
}

fn interruptions(scratch: &Scratch) {
    for reason in [
        Stop::ProductAlarm,
        Stop::UnknownLineage,
        Stop::AccessViolation,
        Stop::MissingTelemetry,
        Stop::SuspectedDisagreement,
        Stop::ReversibleMismatch,
        Stop::PinnedConflict,
        Stop::LostInput,
        Stop::LostCustody,
    ] {
        let mut run = Run::new(scratch, &format!("alarm-{reason:?}"), plan());
        run.enroll(0);
        assert_eq!(run.event(Action::Alarm(reason)), Decision::Stopped(reason));
        let mut run = run.restart();
        assert_eq!(run.journal.progress().stop, Some(reason));
        assert_eq!(reason.class(), ResultClass::Interrupted);
        assert_eq!(run.journal.progress().pending, Some(0));
        assert_eq!(
            run.event(Action::Use {
                index: 0,
                demand: Usage::default()
            }),
            Decision::Blocked
        );
        if reason == Stop::PinnedConflict {
            assert_eq!(
                run.event(Action::CheckedBlock {
                    height: 8,
                    tip: id(8),
                    reset: false
                }),
                Decision::Blocked
            );
            assert_eq!(run.journal.progress().height, 7);
        } else {
            run.through(8);
            assert!(matches!(
                run.record(Action::CheckedBlock {
                    height: 8,
                    tip: id(800),
                    reset: false
                }),
                Err(Error::Invalid("next checked height"))
            ));
        }
    }
    for elapsed in [DATA_GRACE - 1, DATA_GRACE, DATA_GRACE + 1] {
        let mut run = Run::new(scratch, &format!("outage-{elapsed}"), plan());
        run.event(Action::Unavailable(true));
        run.now += 1;
        run.event(Action::Unavailable(true));
        let mut run = run.restart();
        assert_eq!(run.journal.progress().outage_since, Some(RELEASE));
        run.now = RELEASE + elapsed;
        assert_eq!(
            run.event(Action::Unavailable(false)),
            if elapsed > DATA_GRACE {
                Decision::Stopped(Stop::DataUnavailable)
            } else {
                Decision::Recorded
            }
        );
        assert_eq!(run.journal.progress().outage_since, None);
    }
    for elapsed in [ELAPSED_CAP - 1, ELAPSED_CAP, ELAPSED_CAP + 1] {
        let mut run = Run::new(scratch, &format!("elapsed-{elapsed}"), plan());
        run.now += elapsed;
        assert_eq!(
            run.event(Action::Tick),
            if elapsed >= ELAPSED_CAP {
                Decision::Stopped(Stop::Elapsed)
            } else {
                Decision::Recorded
            }
        );
        run.through(1);
    }
    for offset in [0, 1, 2] {
        let mut run = Run::new(scratch, &format!("clock-{offset}"), plan());
        run.now += 1;
        run.event(Action::Tick);
        let mut run = run.restart();
        run.now = RELEASE + offset;
        assert_eq!(
            run.event(Action::Tick),
            if offset == 0 {
                Decision::Stopped(Stop::ClockReversal)
            } else {
                Decision::Recorded
            }
        );
        assert_eq!(run.journal.progress().last_time, RELEASE + offset.max(1));
    }
    for released in [
        u64::MAX - ELAPSED_CAP - 1,
        u64::MAX - ELAPSED_CAP,
        u64::MAX - ELAPSED_CAP + 1,
    ] {
        assert_eq!(
            Calendar::new(Plan { released, ..plan() }, OrderParameters::default()).is_ok(),
            released <= u64::MAX - ELAPSED_CAP
        );
    }
}

fn attempt_budgets(scratch: &Scratch) {
    for elapsed in [899, 900, 901] {
        let mut run = Run::new(scratch, &format!("process-expiry-{elapsed}"), plan());
        run.enroll(0);
        let mut run = run.restart();
        run.now += elapsed;
        assert_eq!(
            run.event(Action::Use {
                index: 0,
                demand: Usage {
                    operations: 1,
                    ..Usage::default()
                }
            }),
            if elapsed < 900 {
                Decision::Turn(Outcome::Enrolled)
            } else {
                Decision::Stopped(Stop::ProcessDeadline)
            }
        );
    }
    for seconds in [0, 1, 899, 900, 901] {
        let mut run = Run::new(scratch, &format!("requested-process-{seconds}"), plan());
        run.through(7);
        assert_eq!(
            run.event(Action::Enroll {
                index: 0,
                prepared_anchor: id(6),
                funded: true,
                fee: 0,
                deadline: RELEASE + seconds,
            }),
            if (1..=900).contains(&seconds) {
                Decision::Turn(Outcome::Enrolled)
            } else {
                Decision::Stopped(Stop::ProcessDeadline)
            }
        );
    }
    for seconds in [899, 900, 901] {
        assert_eq!(
            Calendar::new(
                Plan {
                    process_seconds: seconds,
                    ..plan()
                },
                OrderParameters::default()
            )
            .is_ok(),
            seconds <= 900
        );
    }

    let fields = [
        (
            "operations",
            16,
            (|n| Usage {
                operations: n,
                ..Usage::default()
            }) as fn(u64) -> Usage,
        ),
        ("requests", 4, |n| Usage {
            requests: n,
            ..Usage::default()
        }),
        ("tokens", 32_768, |n| Usage {
            tokens: n,
            ..Usage::default()
        }),
        ("currency", 50, |n| Usage {
            currency: n,
            ..Usage::default()
        }),
        ("gpu", 900, |n| Usage {
            gpu_seconds: n,
            ..Usage::default()
        }),
    ];
    for (name, cap, amount) in fields {
        for demand in [cap - 1, cap, cap + 1] {
            let mut run = Run::new(scratch, &format!("meter-{name}-{demand}"), plan());
            run.enroll(1);
            // Reach the same demand cumulatively, including a process restart.
            run.event(Action::Use {
                index: 1,
                demand: amount(1),
            });
            let mut run = run.restart();
            let reached = run.event(Action::Use {
                index: 1,
                demand: amount(demand - 1),
            });
            assert_eq!(
                reached,
                if demand <= cap {
                    Decision::Turn(Outcome::Enrolled)
                } else {
                    Decision::Stopped(Stop::Meter)
                }
            );
            assert_eq!(
                run.journal.turn(1).unwrap().usage,
                amount(if demand <= cap { demand } else { 1 })
            );
        }
    }
    for demand in [499_999, 500_000, 500_001] {
        let mut run = Run::new(scratch, &format!("fee-{demand}"), plan());
        run.through(101);
        run.event(Action::CheckedBlock {
            height: 102,
            tip: id(102),
            reset: true,
        });
        run.through(103);
        assert!(matches!(
            run.offer(4, id(102), true, 0),
            Err(Error::Invalid("registration fee class"))
        ));
        assert_eq!(
            run.offer(4, id(102), true, demand).unwrap(),
            if demand <= 500_000 {
                Decision::Turn(Outcome::Enrolled)
            } else {
                Decision::Stopped(Stop::Meter)
            }
        );
        assert_eq!(
            run.journal.progress().fees,
            if demand <= 500_000 { demand } else { 0 }
        );
    }
    let mut script = Run::new(scratch, "script-provider", plan());
    script.enroll(0);
    assert_eq!(
        script.event(Action::Use {
            index: 0,
            demand: Usage {
                requests: 1,
                ..Usage::default()
            }
        }),
        Decision::Stopped(Stop::Meter)
    );
    assert_eq!(script.journal.turn(0).unwrap().usage, Usage::default());

    let mut plan = plan();
    plan.meter.currency = u64::MAX;
    let mut run = Run::new(scratch, "currency-overflow", plan);
    run.enroll(1);
    for (demand, total, expected) in [
        (0, 0, Decision::Turn(Outcome::Enrolled)),
        (
            u64::MAX - 1,
            u64::MAX - 1,
            Decision::Turn(Outcome::Enrolled),
        ),
        (1, u64::MAX, Decision::Turn(Outcome::Enrolled)),
        (1, u64::MAX, Decision::Stopped(Stop::Meter)),
    ] {
        let reached = run.event(Action::Use {
            index: 1,
            demand: Usage {
                currency: demand,
                ..Usage::default()
            },
        });
        assert_eq!(reached, expected);
        assert_eq!(run.journal.turn(1).unwrap().usage.currency, total);
    }
    assert_eq!(run.journal.progress().stop, Some(Stop::Meter));
    assert_eq!(run.journal.turn(1).unwrap().usage.currency, u64::MAX);
}

fn file_budget_and_recovery(scratch: &Scratch) {
    let path = scratch.file("budgets");
    let run_plan = plan();
    let account = host(u64::MAX, NonZeroUsize::MIN);
    let mut baseline = METER;
    let mut run = Journal::open(
        open(&path),
        calendar(run_plan),
        LIMITS,
        &mut baseline,
        &account,
    )
    .unwrap();
    assert!(matches!(
        Journal::open(
            open(&path),
            calendar(run_plan),
            LIMITS,
            &mut baseline,
            &account
        ),
        Err(Error::Busy)
    ));
    let second = scratch.file("host-workers");
    assert!(matches!(
        Journal::open(
            open(&second),
            calendar(run_plan),
            LIMITS,
            &mut baseline,
            &account
        ),
        Err(Error::Limit("process workers"))
    ));
    assert_eq!(fs::metadata(&second).unwrap().len(), 0);

    let mut step = Meter {
        read: 0,
        write: 0,
        visits: 1,
    };
    assert!(matches!(
        run.record(|| panic!("refused before clock"), Action::Tick, &mut step),
        Err(Error::Limit("write"))
    ));
    assert_eq!(step.visits, 0);
    drop(run);
    let prefix = fs::read(&path).unwrap();
    assert_eq!(prefix.len() as u64, RECORD_BYTES);
    let mut run = Journal::open(
        open(&path),
        calendar(run_plan),
        LIMITS,
        &mut baseline,
        &account,
    )
    .unwrap();
    let before = baseline;
    let good = run
        .record(|| RELEASE + 1, Action::Tick, &mut baseline)
        .unwrap();
    let cost = before.write - baseline.write;
    let visits = before.visits - baseline.visits;
    assert_eq!((good, cost, visits), (Decision::Recorded, RECORD_BYTES, 1));
    let state = run.progress();
    drop(run);
    let full = fs::read(&path).unwrap();
    let mut restarted = journal(&path, run_plan);
    let mut zero = Meter::default();
    assert_eq!(
        restarted
            .record_at(
                2,
                || panic!("retry sampled the clock"),
                Action::Tick,
                &mut zero
            )
            .unwrap(),
        good,
    );
    assert!(matches!(
        restarted.record_at(
            2,
            || RELEASE,
            Action::Alarm(Stop::AccessViolation),
            &mut zero
        ),
        Err(Error::Invalid("journal position"))
    ));
    assert_eq!(restarted.progress(), state);
    assert_eq!(zero, Meter::default());
    drop(restarted);
    assert_eq!(fs::read(&path).unwrap(), full);

    for workers in [1, 2] {
        let account = host(u64::MAX, NonZeroUsize::new(workers).unwrap());
        let one = Journal::open(
            open(&path),
            calendar(run_plan),
            LIMITS,
            &mut baseline,
            &account,
        )
        .unwrap();
        let other = Journal::open(
            open(&second),
            calendar(run_plan),
            LIMITS,
            &mut baseline,
            &account,
        );
        assert_eq!(other.is_ok(), workers == 2);
        drop(one);
        drop(other);
        assert!(
            Journal::open(
                open(&second),
                calendar(run_plan),
                LIMITS,
                &mut baseline,
                &account
            )
            .is_ok()
        );
    }
    for bytes in [MEMORY_BYTES - 1, MEMORY_BYTES, MEMORY_BYTES + 1] {
        let offered = Arc::new(AtomicU64::new(bytes));
        let sample = offered.clone();
        let account = Budget::new(move || {
            Ok(Capacity {
                parallelism: NonZeroUsize::MIN,
                available_bytes: sample.load(Relaxed),
                byte_limit: sample.load(Relaxed),
            })
        });
        let found = Journal::open(
            open(&path),
            calendar(run_plan),
            LIMITS,
            &mut baseline,
            &account,
        );
        if bytes < MEMORY_BYTES {
            assert!(matches!(found, Err(Error::Limit("resident bytes"))));
            offered.store(MEMORY_BYTES, Relaxed);
            assert_eq!(
                Journal::open(
                    open(&path),
                    calendar(run_plan),
                    LIMITS,
                    &mut baseline,
                    &account
                )
                .unwrap()
                .progress(),
                state
            );
        } else {
            assert_eq!(found.unwrap().progress(), state);
        }
    }

    let mut replay = METER;
    drop(
        Journal::open(
            open(&path),
            calendar(run_plan),
            LIMITS,
            &mut replay,
            &account,
        )
        .unwrap(),
    );
    let read = METER.read - replay.read;
    let replay_visits = METER.visits - replay.visits;
    assert_eq!((read, replay_visits), (cost * 2, 2));

    let replica = scratch.file("replica");
    for examined in [read - 1, read, read + 1] {
        let mut meter = Meter {
            read: examined,
            ..METER
        };
        let observed = Journal::open(
            open(&path),
            calendar(run_plan),
            LIMITS,
            &mut meter,
            &account,
        );
        if examined < read {
            assert!(matches!(observed, Err(Error::Limit("read"))));
            assert_eq!(examined - meter.read, cost);
        } else {
            assert_eq!(observed.unwrap().progress(), state);
            assert_eq!(examined - meter.read, read);
        }
    }
    for max_visits in [replay_visits - 1, replay_visits, replay_visits + 1] {
        let mut meter = Meter {
            visits: max_visits,
            ..METER
        };
        let observed = Journal::open(
            open(&path),
            calendar(run_plan),
            LIMITS,
            &mut meter,
            &account,
        );
        if max_visits < replay_visits {
            assert!(matches!(observed, Err(Error::Limit("record visits"))));
        } else {
            assert_eq!(observed.unwrap().progress(), state);
            assert_eq!(max_visits - meter.visits, replay_visits);
        }
    }
    for (allowance, records, bytes, supplied_visits, expected) in [
        (cost - 1, 2, read, 1, Some("write")),
        (cost, 2, read, 1, None),
        (cost + 1, 2, read, 1, None),
        (cost, 1, read, 1, Some("journal records")),
        (cost, 3, read, 1, None),
        (cost, 2, read - 1, 1, Some("journal bytes")),
        (cost, 2, read + 1, 1, None),
        (cost, 2, read, 0, Some("record visits")),
        (cost, 2, read, 2, None),
    ] {
        fs::write(&replica, &prefix).unwrap();
        let mut run = Journal::open(
            open(&replica),
            calendar(run_plan),
            Limits { bytes, records },
            &mut baseline,
            &account,
        )
        .unwrap();
        let mut meter = Meter {
            write: allowance,
            visits: supplied_visits,
            ..METER
        };
        let found = run.record(|| RELEASE + 1, Action::Tick, &mut meter);
        drop(run);
        if let Some(expected) = expected {
            assert!(matches!(found, Err(Error::Limit(actual)) if actual == expected));
            assert_eq!(meter.write, allowance);
            assert_eq!(fs::read(&replica).unwrap(), prefix);
        } else {
            assert_eq!(found.unwrap(), good);
            assert_eq!(meter.write, allowance - cost);
            assert_eq!(fs::read(&replica).unwrap(), full);
        }
    }
    for records in [0, 1, 2] {
        let observed = journal_end(
            records,
            Limits {
                records: 1,
                ..LIMITS
            },
        );
        assert_eq!(observed.is_ok(), records <= 1);
    }
    let max = u64::MAX / RECORD_BYTES;
    for records in [max - 1, max, max + 1] {
        assert_eq!(journal_end(records, LIMITS).is_ok(), records <= max);
    }
    let mut rolling = journal(&replica, run_plan);
    let mut rolling_meter = Meter {
        write: 32 * cost,
        visits: 33,
        ..METER
    };
    for _ in 0..32 {
        rolling
            .record(|| RELEASE + 2, Action::Tick, &mut rolling_meter)
            .unwrap();
    }
    assert!(matches!(
        rolling.record(|| RELEASE + 2, Action::Tick, &mut rolling_meter),
        Err(Error::Limit("write"))
    ));
    assert_eq!(rolling_meter.write, 0);
    drop(rolling);
    for capacity in [3usize, 4, 5] {
        let mut target = [0; 5];
        let mut meter = Meter { write: 4, ..METER };
        let attempt = write_metered(&mut target[..capacity], &[1, 2, 3, 4], &mut meter);
        let written = capacity.min(4);
        assert_eq!(attempt.is_ok(), capacity >= 4);
        assert_eq!(&target[..written], &[1, 2, 3, 4][..written]);
        assert_eq!(meter.write, (4 - written) as u64);
    }

    for prefix_len in [0, RECORD_BYTES as usize] {
        for tail in 0..=RECORD_BYTES as usize {
            fs::write(&replica, &full[..prefix_len + tail]).unwrap();
            let mut run = journal(&replica, run_plan);
            let partial = tail != 0 && tail != RECORD_BYTES as usize;
            assert_eq!(run.incomplete_tail(), if partial { tail as u64 } else { 0 });
            if partial {
                assert!(matches!(
                    run.record(|| RELEASE, Action::Tick, &mut baseline),
                    Err(Error::Incomplete)
                ));
                assert_eq!(run.progress().last_time, RELEASE);
                assert_eq!(run.discard_incomplete(&mut baseline).unwrap(), tail as u64);
                drop(run);
                assert_eq!(fs::read(&replica).unwrap(), prefix);
                let mut run = journal(&replica, run_plan);
                run.record(|| RELEASE + 1, Action::Tick, &mut baseline)
                    .unwrap();
                drop(run);
                assert_eq!(fs::read(&replica).unwrap(), full);
            } else if prefix_len + tail == full.len() {
                assert_eq!(run.progress(), state);
            } else {
                drop(run);
                assert_eq!(fs::read(&replica).unwrap(), prefix);
            }
        }
    }
    for index in [
        0,
        RECORD_BYTES as usize - 1,
        RECORD_BYTES as usize,
        full.len() - 1,
    ] {
        let mut bad = full.clone();
        bad[index] ^= 1;
        fs::write(&replica, &bad).unwrap();
        assert!(matches!(
            Journal::open(
                open(&replica),
                calendar(run_plan),
                LIMITS,
                &mut baseline,
                &account
            ),
            Err(Error::Corrupt)
        ));
        assert_eq!(fs::read(&replica).unwrap(), bad);
    }
    let mut wrong = run_plan;
    wrong.roles.rotate_left(1);
    assert!(matches!(
        Journal::open(
            open(&path),
            calendar(wrong),
            LIMITS,
            &mut baseline,
            &account
        ),
        Err(Error::Corrupt)
    ));
}

const PROCESS_JOURNAL: &str = "NACRE_B61A_PROCESS_JOURNAL";
const PROCESS_CUT: &str = "NACRE_B61A_PROCESS_CUT";

fn process_end(scratch: &Scratch) {
    let reference = scratch.file("process-reference");
    let mut run = journal(&reference, plan());
    let mut meter = METER;
    let tick = || RELEASE + 1;
    run.record(tick, Action::Tick, &mut meter).unwrap();
    drop(run);
    let full = fs::read(&reference).unwrap();
    let body_bytes = RECORD_BYTES - 32;
    for (boundary, tail, complete) in [
        ("BeforeBody", 0, false),
        ("BodyWritten", body_bytes, false),
        ("BodySynced", body_bytes, false),
        ("MarkerWritten", 0, true),
        ("MarkerSynced", 0, true),
        ("Acknowledged", 0, true),
    ] {
        let path = scratch.file(&format!("process-{boundary}"));
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["pilot_run_fixed_calendar", "--exact", "--test-threads=1"])
            .env(PROCESS_JOURNAL, &path)
            .env(PROCESS_CUT, boundary)
            .output()
            .unwrap();
        assert!(status.status.success(), "child at {boundary}: {status:?}");
        let mut run = journal(&path, plan());
        assert_eq!(run.incomplete_tail(), tail, "{boundary}");
        if complete {
            assert_eq!(run.progress().last_time, RELEASE + 1);
        } else {
            assert_eq!(run.progress().last_time, RELEASE);
            assert_eq!(run.discard_incomplete(&mut meter).unwrap(), tail);
            run.record(tick, Action::Tick, &mut meter).unwrap();
        }
        drop(run);
        assert_eq!(fs::read(&path).unwrap(), full);
    }
}

fn end_child(path: &Path) -> ! {
    let stop = std::env::var(PROCESS_CUT).unwrap();
    let mut run = journal(path, plan());
    let mut meter = METER;
    let end = match stop.as_str() {
        "BeforeBody" => Some(Boundary::BeforeBody),
        "BodyWritten" => Some(Boundary::BodyWritten),
        "BodySynced" => Some(Boundary::BodySynced),
        "MarkerWritten" => Some(Boundary::MarkerWritten),
        "MarkerSynced" => Some(Boundary::MarkerSynced),
        "Acknowledged" => None,
        _ => panic!("unknown publication boundary"),
    };
    run.record_at_boundary(
        run.next_position().unwrap(),
        || RELEASE + 1,
        Action::Tick,
        &mut meter,
        |boundary| {
            if end == Some(boundary) {
                std::process::exit(0);
            }
        },
    )
    .unwrap();
    assert!(end.is_none(), "child missed publication boundary");
    std::process::exit(0)
}

#[test]
fn pilot_run_fixed_calendar() {
    if let Some(path) = std::env::var_os(PROCESS_JOURNAL) {
        end_child(Path::new(&path));
    }
    let scratch = Scratch::new();
    schedule();
    turns(&scratch);
    draws_and_deadlines(&scratch);
    early_review(&scratch);
    learning_review(&scratch);
    comparison_cut(&scratch);
    interruptions(&scratch);
    attempt_budgets(&scratch);
    file_budget_and_recovery(&scratch);
    process_end(&scratch);
}
