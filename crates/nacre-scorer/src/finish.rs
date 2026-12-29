//! Local qualification of exact projection finishes. Selection never enters scorer encoding.

use std::mem::size_of;
use std::time::{Duration, Instant};

use crate::allowance::{
    Amounts, Cause, Hold, Meter, Phase, Placement, ResourceKind, with_reservation,
};
use crate::weights::{ScorerDefinitions, SnapshotBinding};
use crate::{Error, Result};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Finish {
    Wide,
    Guarded,
    SplitCarry,
}

impl Finish {
    pub const ALL: [Self; 3] = [Self::Wide, Self::Guarded, Self::SplitCarry];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Wide => "wide",
            Self::Guarded => "guarded",
            Self::SplitCarry => "split-carry",
        }
    }

    pub const fn index(self) -> usize {
        match self {
            Self::Wide => 0,
            Self::Guarded => 1,
            Self::SplitCarry => 2,
        }
    }
}

/// Hardware and compiled code identity for local, in-process measurements.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FinishDevice {
    pub placement: Placement,
    pub identity: [u8; 16],
    pub capability: u64,
    pub driver_and_compiler: u64,
    pub kernel_build: u64,
}

/// Identity of a measured ordered workload on a particular worker.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FinishKey {
    pub device: FinishDevice,
    pub model: [u8; 32],
    pub snapshot: SnapshotBinding,
    pub definitions: ScorerDefinitions,
    pub layout: u64,
    pub workload: u64,
    pub rows: usize,
    pub columns: usize,
    pub group_width: usize,
    pub batch: usize,
    pub tail: usize,
    pub launch_mode: u64,
    pub resources: [Amounts; 3],
    pub dispatch: [Dispatch; 3],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    Capability,
    Range,
    Snapshot,
    Scratch,
    Parity,
    MissingWork,
    Fallback,
    Completion,
    Attribution,
    Execution,
}

pub type Eligibility = [std::result::Result<(), Rejection>; 3];

/// Exact work and transfer counts for each finish on the keyed workload.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Dispatch {
    pub kernel: &'static str,
    pub work: u128,
    pub submissions: usize,
    pub transfers: Amounts,
}

/// Evidence from the reference and the verified device result, in original
/// output order. The callback also verifies the workload's other diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OrderedResult {
    pub digest: u64,
    pub rows: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    pub result: OrderedResult,
    pub actual_finish: Finish,
    pub placement: Placement,
    pub kernel: &'static str,
    pub completed_work: u128,
    pub fallback_calls: u64,
    pub submissions: usize,
    pub completed_waits: usize,
    pub failed_waits: usize,
    pub device_time: Duration,
    pub transfers: Amounts,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Trial {
    Warmup { series: usize },
    Measure { series: usize, repeat: usize },
}

const SERIES: usize = 2;
const REPEATS: usize = 5;

#[derive(Clone, Copy, Debug)]
pub struct Sample {
    pub wall: Duration,
    pub observation: Observation,
}

#[derive(Debug)]
pub struct Candidate {
    pub finish: Finish,
    pub rejection: Option<Rejection>,
    pub failure: Option<Error>,
    pub rejected_sample: Option<(Trial, Sample)>,
    pub warmups: [Option<Sample>; SERIES],
    pub samples: [[Option<Sample>; REPEATS]; SERIES],
}

impl Candidate {
    fn new(finish: Finish, eligibility: Eligibility) -> Self {
        Self {
            finish,
            rejection: eligibility[finish.index()].err(),
            failure: None,
            rejected_sample: None,
            warmups: [None; SERIES],
            samples: [[None; REPEATS]; SERIES],
        }
    }

    fn ordered_times(&self, series: usize) -> Option<[Duration; REPEATS]> {
        let samples = self.samples.get(series)?;
        let mut wall = [Duration::ZERO; REPEATS];
        for (elapsed, sample) in wall.iter_mut().zip(samples) {
            *elapsed = sample.as_ref()?.wall;
        }
        wall.sort_unstable();
        Some(wall)
    }

    pub fn summary(&self, series: usize) -> Option<(Duration, Duration)> {
        let wall = self.ordered_times(series)?;
        Some((wall[REPEATS / 2], wall[REPEATS - 1]))
    }
}

fn verify(
    finish: Finish,
    key: &FinishKey,
    expected: OrderedResult,
    observation: Observation,
) -> std::result::Result<(), Rejection> {
    if observation.result != expected {
        return Err(Rejection::Parity);
    }
    if observation.actual_finish != finish
        || observation.placement != key.device.placement
        || observation.kernel.is_empty()
    {
        return Err(Rejection::Attribution);
    }
    if observation.completed_work == 0
        || observation.submissions == 0
        || observation.device_time.is_zero()
    {
        return Err(Rejection::MissingWork);
    }
    if observation.fallback_calls != 0 {
        return Err(Rejection::Fallback);
    }
    if observation.completed_waits != observation.submissions || observation.failed_waits != 0 {
        return Err(Rejection::Completion);
    }
    if observation.dispatch() != key.dispatch[finish.index()] {
        return Err(Rejection::Attribution);
    }
    Ok(())
}

impl Observation {
    pub fn dispatch(&self) -> Dispatch {
        Dispatch {
            kernel: self.kernel,
            work: self.completed_work,
            submissions: self.submissions,
            transfers: self.transfers,
        }
    }
}

/// A cached local qualification for one workload. Each retained decision
/// holds its own EP storage reservation and releases it on drop.
pub struct FinishDecision {
    key: FinishKey,
    candidates: [Candidate; 3],
    selected: Option<Finish>,
    meter: Meter,
    _storage: Hold,
}

impl FinishDecision {
    pub const fn storage_bytes() -> u128 {
        size_of::<Self>() as u128
    }

    pub fn candidates(&self) -> &[Candidate; 3] {
        &self.candidates
    }

    pub fn uses_account(&self, meter: &Meter) -> bool {
        self.meter.same_account(meter)
    }

    pub fn resolve(&self, current: &FinishKey, eligibility: Eligibility) -> Result<Finish> {
        let finish = self.qualified(current, eligibility)?;
        self.meter.check_available(
            current.resources[finish.index()],
            Phase::Forward,
            current.device.placement,
        )?;
        Ok(finish)
    }

    fn qualified(&self, current: &FinishKey, eligibility: Eligibility) -> Result<Finish> {
        if &self.key != current {
            return Err(Error::Projection("stale finish measurements"));
        }
        let finish = self
            .selected
            .ok_or(Error::Projection("no qualified finish measurements"))?;
        if eligibility[finish.index()].is_err() {
            return Err(Error::Projection("measured finish no longer eligible"));
        }
        Ok(finish)
    }

    /// Execute with the measured reservation in hand for backends that
    /// charge device calls directly to it.
    pub fn execute_admitted<T>(
        &mut self,
        current: &FinishKey,
        eligibility: Eligibility,
        run: impl FnOnce(Finish, Hold) -> Result<T>,
    ) -> Result<T> {
        let result = (|| {
            let finish = self.qualified(current, eligibility)?;
            let hold = self.meter.reserve(
                current.resources[finish.index()],
                Phase::Forward,
                current.device.placement,
            )?;
            let output = run(finish, hold)?;
            self.meter
                .cancellation()
                .check(Phase::Completion, current.device.placement)?;
            Ok(output)
        })();
        result.inspect_err(|_| self.selected = None)
    }

    /// Check the current key and supply before running the strict route.
    /// A failed attempt invalidates the decision for subsequent calls.
    pub fn execute<T>(
        &mut self,
        current: &FinishKey,
        eligibility: Eligibility,
        run: impl FnOnce(Finish) -> Result<T>,
    ) -> Result<T> {
        self.execute_admitted(current, eligibility, |finish, hold| {
            with_reservation(hold, || run(finish))
        })
    }
}

/// Run warmups and two independent rotating series. The callback executes
/// with the same EP account and returns only after ordered verification and
/// synchronization. This entry point serves backends that reserve their
/// individual calls and allocations internally against the supplied meter.
/// Cold setup is done and measured by the caller before
/// the first warmup. A failed trial cannot contribute a timing to selection.
pub fn calibrate(
    key: FinishKey,
    meter: Meter,
    eligibility: Eligibility,
    incumbent: Finish,
    expected: OrderedResult,
    mut run: impl FnMut(Finish, Trial, &Meter) -> Result<Observation>,
) -> Result<FinishDecision> {
    let demand = key.resources;
    let placement = key.device.placement;
    calibrate_with(
        key,
        meter,
        eligibility,
        incumbent,
        expected,
        |finish, meter| meter.reserve(demand[finish.index()], Phase::Forward, placement),
        |finish, trial, meter, hold| with_reservation(hold, || run(finish, trial, meter)),
    )
}

/// Run each trial with an atomic reservation for its complete plan. The
/// backend owns the reservation and issues its calls against it.
pub fn calibrate_admitted(
    key: FinishKey,
    meter: Meter,
    eligibility: Eligibility,
    incumbent: Finish,
    expected: OrderedResult,
    mut run: impl FnMut(Finish, Trial, Hold) -> Result<Observation>,
) -> Result<FinishDecision> {
    let demand = key.resources;
    let placement = key.device.placement;
    calibrate_with(
        key,
        meter,
        eligibility,
        incumbent,
        expected,
        |finish, meter| meter.reserve(demand[finish.index()], Phase::Forward, placement),
        |finish, trial, _meter, hold| run(finish, trial, hold),
    )
}

fn calibrate_with<T>(
    key: FinishKey,
    meter: Meter,
    eligibility: Eligibility,
    incumbent: Finish,
    expected: OrderedResult,
    mut admit: impl FnMut(Finish, &Meter) -> Result<T>,
    mut run: impl FnMut(Finish, Trial, &Meter, T) -> Result<Observation>,
) -> Result<FinishDecision> {
    check_range(key.columns, key.group_width)?;
    if expected.rows == 0 {
        return Err(Error::Shape("empty finish calibration"));
    }
    let bytes = Amounts::default().with(ResourceKind::HostBytes, FinishDecision::storage_bytes());
    let mut storage = meter.reserve(bytes, Phase::Setup, key.device.placement)?;
    storage.record_allocation(bytes)?;
    let mut candidates = Finish::ALL.map(|finish| Candidate::new(finish, eligibility));
    for series in 0..SERIES {
        for repeat in 0..=REPEATS {
            let trial = if repeat == 0 {
                Trial::Warmup { series }
            } else {
                Trial::Measure {
                    series,
                    repeat: repeat - 1,
                }
            };
            for offset in 0..Finish::ALL.len() {
                let index = (series + repeat + offset) % Finish::ALL.len();
                let candidate = &mut candidates[index];
                if candidate.rejection.is_some() {
                    continue;
                }
                let admission = admit(candidate.finish, &meter)?;
                let start = Instant::now();
                let result = run(candidate.finish, trial, &meter, admission);
                let wall = start.elapsed();
                meter
                    .cancellation()
                    .check(Phase::Completion, key.device.placement)?;
                match result {
                    Ok(observation) => {
                        let sample = Sample { wall, observation };
                        match verify(candidate.finish, &key, expected, observation) {
                            Ok(()) => match trial {
                                Trial::Warmup { series } => {
                                    candidate.warmups[series] = Some(sample)
                                }
                                Trial::Measure { series, repeat } => {
                                    candidate.samples[series][repeat] = Some(sample);
                                }
                            },
                            Err(reason) => {
                                candidate.rejection = Some(reason);
                                candidate.rejected_sample = Some((trial, sample));
                            }
                        }
                    }
                    Err(error @ Error::Resource(resource)) if resource.cause != Cause::Device => {
                        return Err(error);
                    }
                    Err(error) => {
                        candidate.rejection = Some(Rejection::Execution);
                        candidate.failure = Some(error);
                    }
                }
            }
        }
    }
    let selected = select(&candidates, incumbent);
    Ok(FinishDecision {
        key,
        candidates,
        selected,
        meter,
        _storage: storage,
    })
}

fn select(candidates: &[Candidate; 3], incumbent: Finish) -> Option<Finish> {
    let control = &candidates[incumbent.index()];
    if control.rejection.is_some() {
        return None;
    }
    let control_first = control.summary(0)?;
    let control_second = control.summary(1)?;
    for candidate in candidates {
        if candidate.finish == incumbent || candidate.rejection.is_some() {
            continue;
        }
        let Some(first) = candidate.summary(0) else {
            continue;
        };
        let Some(second) = candidate.summary(1) else {
            continue;
        };
        if first.1 > control_first.1 || second.1 > control_second.1 {
            continue;
        }
        // With five defined repeats, compare the middle three observations
        // in each series. Overlap with the incumbent leaves no clear win.
        if (0..SERIES).any(|series| {
            candidate.ordered_times(series).unwrap()[REPEATS - 2]
                >= control.ordered_times(series).unwrap()[1]
        }) {
            continue;
        }
        // Equal medians or a lead that changes between the two independent
        // series leave the incumbent in place.
        let wins = candidates.iter().all(|other| {
            other.finish == candidate.finish
                || other.rejection.is_some()
                || other.summary(0).zip(other.summary(1)).is_some_and(
                    |(other_first, other_second)| {
                        first.0 < other_first.0 && second.0 < other_second.0
                    },
                )
        });
        if wins {
            return Some(candidate.finish);
        }
    }
    Some(incumbent)
}

impl FinishKey {
    pub fn check_snapshot(&self, snapshot: &crate::QuantizedWeights) -> Result<()> {
        if self.snapshot != snapshot.binding()
            || self.model != snapshot.model_hash()
            || self.definitions != snapshot.definitions()
        {
            return Err(Error::Projection(
                "finish measurements use another snapshot",
            ));
        }
        Ok(())
    }
}

/// Check the common arithmetic envelope before admitting a fused route.
/// A legal dot is strictly smaller than 2^20 in magnitude, the activation
/// and weight scales are at most 2^24 and 2^28, and groups fit in u32.
/// Thus all ordered prefixes fit in signed 128 bits. The largest unsigned
/// CUDA low-limb increment over 16 groups is 16*(2^32-1)*2^28. On Metal
/// splitting at bit 31 leaves both signed partials in range, including
/// the carry into the upper partial.
pub fn check_range(columns: usize, group_width: usize) -> Result<()> {
    if columns == 0
        || columns > crate::MAX_AXIS
        || !(1..=64).contains(&group_width)
        || !columns.is_multiple_of(group_width)
    {
        return Err(Error::Projection("unsupported exact finish geometry"));
    }
    Ok(())
}

/// Check the finish's device support and measured scratch before admitting it.
pub fn check_eligibility(
    columns: usize,
    group_width: usize,
    supported: bool,
    scratch: u128,
    available: u128,
) -> std::result::Result<(), Rejection> {
    if !supported {
        return Err(Rejection::Capability);
    }
    check_range(columns, group_width).map_err(|_| Rejection::Range)?;
    if scratch > available {
        return Err(Rejection::Scratch);
    }
    Ok(())
}

#[cfg(test)]
fn synthetic_observation(
    finish: Finish,
    placement: Placement,
    expected: OrderedResult,
) -> Observation {
    Observation {
        result: expected,
        actual_finish: finish,
        placement,
        kernel: "simulated projection",
        completed_work: 3,
        fallback_calls: 0,
        submissions: 1,
        completed_waits: 1,
        failed_waits: 0,
        device_time: Duration::from_nanos(1),
        transfers: Amounts::default(),
    }
}

#[cfg(test)]
#[test]
fn pilot_measured_finish_selection() {
    use crate::allowance::{Cancellation, DeviceCall, Outcome};
    use nacre_model::{Config, Weights};

    let weights = Weights::zero(Config::nacre_tiny()).unwrap();
    let snapshot = crate::QuantizedWeights::new(&weights).unwrap();
    let placement = Placement::Simulated { worker: 2 };
    let expected = OrderedResult { digest: 3, rows: 1 };
    let key = FinishKey {
        device: FinishDevice {
            placement,
            identity: [1; 16],
            capability: 2,
            driver_and_compiler: 3,
            kernel_build: 4,
        },
        model: snapshot.model_hash(),
        snapshot: snapshot.binding(),
        definitions: snapshot.definitions(),
        layout: 5,
        workload: 6,
        rows: 1,
        columns: 64,
        group_width: 4,
        batch: 1,
        tail: 1,
        launch_mode: 7,
        resources: [Amounts::default()
            .with(ResourceKind::DeviceBytes, 24)
            .with(ResourceKind::Work, 3); 3],
        dispatch: [Dispatch {
            kernel: "simulated projection",
            work: 3,
            submissions: 1,
            transfers: Amounts::default(),
        }; 3],
    };
    let allowed = [Ok(()); 3];
    assert_eq!(
        check_eligibility(64, 4, false, 3, 3),
        Err(Rejection::Capability)
    );
    assert_eq!(
        check_eligibility(64, 4, true, 3, 2),
        Err(Rejection::Scratch)
    );
    assert_eq!(check_eligibility(64, 4, true, 3, 3), Ok(()));
    let mut wrong_work = synthetic_observation(Finish::Wide, placement, expected);
    wrong_work.completed_work += 1;
    assert_eq!(
        verify(Finish::Wide, &key, expected, wrong_work),
        Err(Rejection::Attribution)
    );
    let timing = |first: [u64; 3], second: [u64; 3]| {
        Finish::ALL.map(|finish| {
            let mut candidate = Candidate::new(finish, allowed);
            let values = [first[finish.index()], second[finish.index()]];
            candidate.samples = values.map(|time| {
                [Some(Sample {
                    wall: Duration::from_nanos(time),
                    observation: synthetic_observation(finish, placement, expected),
                }); REPEATS]
            });
            candidate
        })
    };
    assert_eq!(
        select(&timing([5, 3, 4], [6, 3, 5]), Finish::Wide),
        Some(Finish::Guarded)
    );
    assert_eq!(
        select(&timing([5, 3, 2], [6, 5, 3]), Finish::Wide),
        Some(Finish::SplitCarry)
    );
    assert_eq!(
        select(&timing([5, 3, 4], [6, 5, 3]), Finish::Wide),
        Some(Finish::Wide)
    );
    let mut noisy = timing([5, 4, 6], [6, 5, 7]);
    noisy[1].samples[0][0].as_mut().unwrap().wall = Duration::from_nanos(5);
    noisy[1].samples[0][1].as_mut().unwrap().wall = Duration::from_nanos(5);
    assert_eq!(select(&noisy, Finish::Wide), Some(Finish::Wide));
    let mut candidates = timing([5, 5, 6], [6, 6, 7]);
    assert_eq!(select(&candidates, Finish::Wide), Some(Finish::Wide));
    candidates[2].samples[0][0] = None;
    candidates[2].rejection = Some(Rejection::Parity);
    assert_eq!(select(&candidates, Finish::Wide), Some(Finish::Wide));
    let mut candidates = timing([5, 3, 2], [6, 5, 3]);
    candidates[2].samples[0][0].as_mut().unwrap().wall = Duration::from_nanos(7);
    assert_eq!(select(&candidates, Finish::Wide), Some(Finish::Wide));
    candidates[2].rejection = Some(Rejection::Fallback);
    assert_eq!(select(&candidates, Finish::Wide), Some(Finish::Guarded));
    candidates[0].rejection = Some(Rejection::Completion);
    assert_eq!(select(&candidates, Finish::Wide), None);
    assert_eq!(
        select(
            &Finish::ALL.map(|f| Candidate::new(f, allowed)),
            Finish::Wide
        ),
        None
    );

    let demand = FinishDecision::storage_bytes();
    let budget = |bytes| {
        key.resources[0]
            .with(ResourceKind::HostBytes, bytes)
            .with(ResourceKind::Work, 72)
    };
    let unavailable = Meter::new(budget(demand - 1), Cancellation::default());
    assert!(matches!(
        calibrate(key.clone(), unavailable, allowed, Finish::Wide, expected, |_, _, _| {
            panic!("calibration exceeded its host allowance")
        }),
        Err(Error::Resource(resource))
            if resource.kind == ResourceKind::HostBytes && resource.cause == Cause::Limit
    ));

    for bytes in [demand, demand + 1] {
        let meter = Meter::new(budget(bytes), Cancellation::default());
        let mut trials = Vec::new();
        let mut decision = calibrate(
            key.clone(),
            meter.clone(),
            allowed,
            Finish::Wide,
            expected,
            |finish, trial, meter| {
                trials.push((finish, trial));
                let mut hold = meter.reserve(
                    Amounts::default().with(ResourceKind::Work, 3),
                    Phase::Forward,
                    placement,
                )?;
                let attempted = hold.issue(DeviceCall::Work(3))?;
                if finish == Finish::SplitCarry {
                    attempted.finish(Outcome::Failed);
                    return Err(Error::Projection("failed simulated finish"));
                }
                attempted.finish(Outcome::Completed);
                let mut observation = synthetic_observation(finish, placement, expected);
                if finish == Finish::Guarded {
                    observation.result.digest ^= 1;
                }
                Ok(observation)
            },
        )
        .unwrap();
        assert_eq!(decision.candidates()[1].rejection, Some(Rejection::Parity));
        assert_eq!(
            decision.candidates()[2].rejection,
            Some(Rejection::Execution)
        );
        assert_eq!(trials.len(), 14);
        assert_eq!(meter.usage().attempted.get(ResourceKind::Work), 42);
        assert_eq!(meter.usage().failed.get(ResourceKind::Work), 3);
        assert_eq!(decision.resolve(&key, allowed), Ok(Finish::Wide));
        let changed = FinishKey {
            tail: 2,
            ..key.clone()
        };
        assert!(decision.resolve(&changed, allowed).is_err());
        assert!(
            decision
                .resolve(&key, [Err(Rejection::Scratch), Ok(()), Ok(())])
                .is_err()
        );
        let competing = meter
            .reserve(key.resources[0], Phase::Forward, placement)
            .unwrap();
        assert!(matches!(decision.resolve(&key, allowed),
            Err(Error::Resource(resource)) if resource.cause == Cause::Limit));
        drop(competing);
        assert_eq!(decision.resolve(&key, allowed), Ok(Finish::Wide));
        let failed = decision.execute(&key, allowed, |_| {
            Err::<(), _>(Error::Projection("failed chosen finish"))
        });
        assert!(failed.is_err());
        assert!(decision.resolve(&key, allowed).is_err());
        drop(decision);
        assert_eq!(meter.remaining(ResourceKind::HostBytes), bytes);
    }
    let cancellation = Cancellation::default();
    let rejected_trial = Trial::Measure {
        series: 0,
        repeat: REPEATS - 1,
    };
    let rejected = calibrate(
        key.clone(),
        Meter::new(budget(demand), cancellation.clone()),
        allowed,
        Finish::Wide,
        expected,
        |finish, trial, _| {
            let mut observed = synthetic_observation(finish, placement, expected);
            if finish == Finish::Guarded && trial == rejected_trial {
                observed.result.digest ^= 1;
            }
            Ok(observed)
        },
    )
    .unwrap();
    let guard = &rejected.candidates()[Finish::Guarded.index()];
    assert_eq!(guard.rejection, Some(Rejection::Parity));
    assert!(guard.summary(0).is_none());
    let (trial, sample) = guard.rejected_sample.unwrap();
    assert_eq!(trial, rejected_trial);
    assert_ne!(sample.observation.result, expected);

    let bytes_per_upload = 8;
    let mut admitted_key = key.clone();
    admitted_key.resources[0] = key.resources[0]
        .with(ResourceKind::UploadCalls, 1)
        .with(ResourceKind::UploadBytes, bytes_per_upload);
    let rejected = calibrate_admitted(
        admitted_key.clone(),
        Meter::new(
            budget(demand).with(ResourceKind::UploadCalls, 1),
            Cancellation::default(),
        ),
        allowed,
        Finish::Wide,
        expected,
        |_, _, _| panic!("unfunded calibration reached the callback"),
    );
    assert!(matches!(rejected, Err(Error::Resource(resource))
        if resource.kind == ResourceKind::UploadBytes && resource.cause == Cause::Limit));
    let only_wide = [Ok(()), Err(Rejection::Capability), Err(Rejection::Scratch)];
    let passes = (SERIES * (REPEATS + 1) + 1) as u128;
    let limits = budget(demand)
        .with(ResourceKind::UploadCalls, passes)
        .with(ResourceKind::UploadBytes, bytes_per_upload * passes);
    let meter = Meter::new(limits, Cancellation::default());
    let charge = |hold: &mut Hold| {
        assert!(
            matches!(meter.reserve(key.resources[0], Phase::Forward, placement),
            Err(Error::Resource(resource)) if resource.kind == ResourceKind::DeviceBytes)
        );
        hold.issue(DeviceCall::Upload(bytes_per_upload))?
            .finish(Outcome::Completed);
        Ok(())
    };
    let mut decision = calibrate_admitted(
        admitted_key.clone(),
        meter.clone(),
        only_wide,
        Finish::Wide,
        expected,
        |finish, _, mut hold| {
            charge(&mut hold)?;
            Ok(synthetic_observation(finish, placement, expected))
        },
    )
    .unwrap();
    assert_eq!(
        decision.candidates()[1].rejection,
        Some(Rejection::Capability)
    );
    assert_eq!(decision.candidates()[2].rejection, Some(Rejection::Scratch));
    decision
        .execute_admitted(&admitted_key, only_wide, |_, mut hold| charge(&mut hold))
        .unwrap();
    assert_eq!(
        meter.usage().attempted.get(ResourceKind::UploadBytes),
        bytes_per_upload * passes
    );
    assert!(
        matches!(decision.resolve(&admitted_key, only_wide), Err(Error::Resource(resource))
        if resource.kind == ResourceKind::UploadCalls)
    );

    let meter = Meter::new(budget(demand), cancellation.clone());
    let result = calibrate(
        key.clone(),
        meter.clone(),
        allowed,
        Finish::Wide,
        expected,
        |finish, _, _| {
            cancellation.cancel();
            Ok(synthetic_observation(finish, placement, expected))
        },
    );
    assert!(matches!(result, Err(Error::Resource(resource)) if resource.cause == Cause::Cancelled));
    assert_eq!(meter.remaining(ResourceKind::HostBytes), demand);
    for width in [1, 4, 16, 64] {
        let columns = crate::MAX_AXIS / width * width;
        assert!(check_range(columns - width, width).is_ok());
        assert!(check_range(columns, width).is_ok());
        assert!(check_range(columns + width, width).is_err());
    }
    assert!(check_range(0, 1).is_err());
    assert!(check_range(65, 65).is_err());
    assert!(check_range(64, 0).is_err());
    println!("CPU selector verified simulated decisions and EP limits. Real device work: 0.");
}
