//! Formal chemical arithmetic and exact physical quantities for generator 1.

use super::{
    Error, InputSink, Job, JobContext, JobSource, Result, Signed, StageUsage, Streams, Turn,
    TurnInput, WorkLimits, math, notation,
};

const CHEMISTRY: u64 = 14;
const PHYSICS: u64 = 15;
const CHEMISTRY_ANSWER_FIELDS: usize = 8;
const PHYSICS_ANSWER_FIELDS: usize = 22;
const MIN_P: u8 = 3;
const MAX_P: u8 = 10;

pub(super) struct State {
    p: u8,
    exercise: Exercise,
}

enum Exercise {
    Chemistry([i64; 4]),
    Physics(Physics),
}

struct Physics {
    u: i64,
    a: i64,
    t: i64,
    voltage: i64,
    resistances: Vec<i64>,
    m: i64,
    n: i64,
    v: i64,
    exponents: [i64; 3],
}

fn parameter<R: JobSource>(job: &JobContext<'_, R>) -> Result<u8, R> {
    job.level()
        .checked_add(MIN_P)
        .filter(|&p| p <= MAX_P)
        .ok_or(Error::InvalidRules("quantity level"))
}

pub(super) fn build<R: JobSource>(
    job: &Job<R>,
    streams: &mut Streams<'_, R>,
    input: &mut InputSink,
    usage: &mut StageUsage,
) -> Result<State, R> {
    let context = job.context();
    let family = context.family();
    let p = parameter(&context)?;
    let fields = match family {
        CHEMISTRY => 4,
        PHYSICS => u32::from(p) + 10,
        _ => return Err(job.refusal()),
    };
    let word_limit = WorkLimits::for_family(family).words;
    if streams.usage().words > word_limit - fields {
        return Err(Error::InvalidRules("generated word limit"));
    }
    // Account for the retained fields, construction temporaries and both field scans.
    math::record_work(&context, usage, fields as usize + 8, 2 * fields)?;
    let band = u64::from(p);
    let exercise = if family == CHEMISTRY {
        let x = streams.p(0, 10 * band)?;
        let y = 2 * streams.p(0, x + 1)?;
        let z = streams.u(0, x + 1)?;
        let g = streams.p(0, 100 * band)?;
        let fields = [x as i64, y as i64, i64::from(z), g as i64];
        notation::prompt(job, fields, input)?;
        Exercise::Chemistry(fields)
    } else {
        let u = streams.s(0, 99)?;
        let a = streams.s(0, 99)?;
        let t = streams.p(0, 10 * band)? as i64;
        let voltage = streams.p(0, 99)? as i64;
        let mut resistances = Vec::with_capacity(usize::from(p));
        for _ in 0..p {
            resistances.push(streams.p(0, 99)? as i64);
        }
        let m = streams.p(0, 99)? as i64;
        let n = streams.p(0, 99)? as i64;
        let v = streams.s(0, 99)?;
        let exponents = [
            streams.s(0, band)?,
            streams.s(0, band)?,
            streams.s(0, band)?,
        ];
        notation::prompt(
            job,
            [u, a, t, voltage]
                .into_iter()
                .chain(resistances.iter().copied())
                .chain([m, n, v])
                .chain(exponents),
            input,
        )?;
        Exercise::Physics(Physics {
            u,
            a,
            t,
            voltage,
            resistances,
            m,
            n,
            v,
            exponents,
        })
    };
    Ok(State { p, exercise })
}

fn signed(value: i64) -> Signed {
    Signed::new(value < 0, u128::from(value.unsigned_abs()))
}

fn field<R: JobSource>(value: Signed) -> Result<i64, R> {
    i64::try_from(value).map_err(|_| Error::InvalidRules("quantity answer field"))
}

fn fraction<R: JobSource>(
    job: &JobContext<'_, R>,
    numerator: Signed,
    denominator: Signed,
    cells: usize,
    usage: &mut StageUsage,
) -> Result<[i64; 2], R> {
    let (numerator, denominator) =
        math::reduce(job, numerator, denominator.magnitude(), cells, usage)?;
    Ok([
        field::<R>(numerator)?,
        field::<R>(Signed::new(false, denominator))?,
    ])
}

fn chemistry_answer<R: JobSource>(
    job: &JobContext<'_, R>,
    [x, y, z, g]: [i64; 4],
    cells: usize,
    usage: &mut StageUsage,
) -> Result<[i64; CHEMISTRY_ANSWER_FIELDS], R> {
    let add = |a, b| math::add(job, a, b);
    let mul = |a, b| math::multiply(job, a, b);
    let [twice_carbon, water, oxygen_in_fuel] =
        [mul(signed(2), signed(x))?, signed(y / 2), signed(-z)];
    let oxygen_numerator = add(add(twice_carbon, water)?, oxygen_in_fuel)?;
    // The oxygen numerator is >= x + 1. An even numerator gives first
    // coefficient 1. An odd numerator forces an even first coefficient,
    // and doubling makes the oxygen coefficient odd, so the tuple has gcd 1.
    let oxygen = field::<R>(oxygen_numerator)?;
    let (fuel, oxygen) = if oxygen % 2 == 0 {
        (1, oxygen / 2)
    } else {
        (2, oxygen)
    };
    let dioxide = field::<R>(mul(signed(fuel), signed(x))?)?;
    let water = field::<R>(mul(signed(fuel), water)?)?;
    let mass = add(
        add(mul(signed(12), signed(x))?, signed(y))?,
        mul(signed(16), signed(z))?,
    )?;
    let [mass_num, mass_den] = fraction(
        job,
        mul(mul(signed(44), signed(g))?, signed(x))?,
        mass,
        cells,
        usage,
    )?;
    let [state_num, state_den] = fraction(
        job,
        add(mul(signed(2), signed(z))?, signed(-y))?,
        signed(x),
        cells,
        usage,
    )?;
    Ok([
        fuel, oxygen, dioxide, water, mass_num, mass_den, state_num, state_den,
    ])
}

impl Physics {
    fn answer<R: JobSource>(
        &self,
        job: &JobContext<'_, R>,
        cells: usize,
        usage: &mut StageUsage,
    ) -> Result<[i64; PHYSICS_ANSWER_FIELDS], R> {
        let add = |a, b| math::add(job, a, b);
        let mul = |a, b| math::multiply(job, a, b);
        let u = signed(self.u);
        let t = signed(self.t);
        let displacement = mul(t, add(mul(signed(2), u)?, mul(signed(self.a), t)?)?)?;
        let [distance_num, distance_den] = fraction(job, displacement, signed(2), cells, usage)?;

        let mut resistance = signed(0);
        for &value in &self.resistances {
            resistance = add(resistance, signed(value))?;
        }
        let [current_num, current_den] =
            fraction(job, signed(self.voltage), resistance, cells, usage)?;

        let m = signed(self.m);
        let n = signed(self.n);
        let momentum = add(mul(m, u)?, mul(n, signed(self.v))?)?;
        let [velocity_num, velocity_den] = fraction(job, momentum, add(m, n)?, cells, usage)?;

        let [i, j, k] = self.exponents;
        let length = field::<R>(add(signed(i), signed(k))?)?;
        let time = field::<R>(add(signed(j), mul(signed(-2), signed(i))?)?)?;
        Ok([
            distance_num,
            distance_den,
            0,
            1,
            0,
            0,
            current_num,
            current_den,
            0,
            0,
            0,
            1,
            velocity_num,
            velocity_den,
            0,
            1,
            -1,
            0,
            i,
            length,
            time,
            0,
        ])
    }
}

pub(super) fn check_turn<R: JobSource>(
    job: &JobContext<'_, R>,
    state: State,
    input: TurnInput<'_>,
    usage: &mut StageUsage,
) -> Result<Turn<State>, R> {
    let (family, arity, payload) = match &state.exercise {
        Exercise::Chemistry(_) => (CHEMISTRY, CHEMISTRY_ANSWER_FIELDS, 4),
        Exercise::Physics(physics) => (
            PHYSICS,
            PHYSICS_ANSWER_FIELDS,
            physics.resistances.len() + 10,
        ),
    };
    if job.family() != family || parameter(job)? != state.p {
        return Err(Error::InvalidRules("quantity state context"));
    }
    let TurnInput::Answer(answer) = input else {
        return Ok(Turn::Fail);
    };
    // Keep room for the prompt, p, both answer buffers and thirty-two
    // expression temporaries. Nonzero reductions add their own scratch.
    let cells = payload + 1 + 2 * PHYSICS_ANSWER_FIELDS + 32;
    math::record_work(job, usage, cells, 0)?;
    let mut submitted = [0; PHYSICS_ANSWER_FIELDS];
    let submitted = &mut submitted[..arity];
    if !notation::integer_list(job, answer, submitted)? {
        return Ok(Turn::Fail);
    }
    let resistance_visits = if family == PHYSICS {
        u32::from(state.p)
    } else {
        0
    };
    math::record_work(job, usage, cells, arity as u32 + resistance_visits)?;
    let matches = match state.exercise {
        Exercise::Chemistry(fields) => submitted == chemistry_answer(job, fields, cells, usage)?,
        Exercise::Physics(physics) => submitted == physics.answer(job, cells, usage)?,
    };
    Ok(if matches { Turn::Pass } else { Turn::Fail })
}

#[cfg(test)]
fn witness_for<E>(state: &State, space: super::SpaceId) -> std::result::Result<Vec<u32>, Error<E>> {
    // Test the divisor pairs up to the square root of the denominator.
    // All denominators are at most 3002, so this takes at most 54 trials.
    fn reduced(n: i64, d: i64) -> [i64; 2] {
        let mut divisor = 1;
        for factor in (1..).take_while(|factor| factor * factor <= d) {
            if d % factor == 0 {
                for candidate in [factor, d / factor] {
                    if n % candidate == 0 {
                        divisor = divisor.max(candidate);
                    }
                }
            }
        }
        [n / divisor, d / divisor]
    }

    let fields = match &state.exercise {
        Exercise::Chemistry([x, y, z, g]) => {
            let balance = (1..=2)
                .find_map(|fuel| {
                    let dioxide = fuel * x;
                    let water = fuel * y / 2;
                    let deficit = 2 * dioxide + water - fuel * z;
                    (deficit % 2 == 0).then_some([fuel, deficit / 2, dioxide, water])
                })
                .unwrap();
            let dioxide_mass = (12 + 16 + 16) * x * g;
            balance
                .into_iter()
                .chain(reduced(dioxide_mass, 12 * x + 16 * z + y))
                .chain(reduced(2 * z - y, *x))
                .collect::<Vec<_>>()
        }
        Exercise::Physics(Physics {
            u,
            a,
            t,
            voltage,
            resistances,
            m,
            n,
            v,
            exponents: [i, j, k],
        }) => {
            let total_mass = m + n;
            reduced(2 * u * t + a * t * t, 2)
                .into_iter()
                .chain([0, 1, 0, 0])
                .chain(reduced(*voltage, resistances.iter().sum()))
                .chain([0, 0, 0, 1])
                .chain(reduced(u * total_mass + n * (v - u), total_mass))
                .chain([0, 1, -1, 0])
                .chain([*i, i + k, j - i - i, 0])
                .collect()
        }
    };
    let answer = fields
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(",");
    super::answer_witness(&answer, space, nacre_text::END_OF_TEXT)
}

#[cfg(test)]
pub(super) fn witness<R: JobSource>(
    job: &Job<R>,
    space: super::SpaceId,
    usage: &mut super::BuildUsage,
) -> Result<Vec<u32>, R> {
    let mut streams = Streams::new(job);
    let mut input = InputSink::new(job.resolved().reservations.input);
    let state = build(job, &mut streams, &mut input, &mut usage.stage);
    usage.draws = streams.usage();
    let state = state?;
    usage.stage.input_ids = input.len();
    witness_for(&state, space)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use nacre_rules::{
        ParameterTable,
        outcome::{OutcomeDraw, Plan},
    };
    use nacre_text::{END_OF_TEXT, OBSERVATION, THINK_CLOSE, USER};

    use super::*;
    use crate::families::{
        self, BuildUsage, Counters, Draw, DrawUsage, GENERATED_KIND, InputLimit, ResolvedJob,
        SpanDecoder, Verdict, answer_witness,
        api::test_support::{RuleJobs, base_receipt, shadow_jobs, shadow_registry},
        history,
        notation::fixture_space,
    };

    const FACTORS: [usize; 8] = [1, 2, 4, 8, 16, 32, 64, 126];
    const FAMILIES: [u64; 2] = [14, 15];

    fn band_job(family: u64, level: u8) -> Job<RuleJobs> {
        let source = shadow_jobs(&shadow_registry(), 2, level);
        let band = source
            .schedule()
            .bands()
            .iter()
            .find(|band| band.family().id == family && band.level() == level)
            .unwrap();
        Job::validate(&source, band.first(), GENERATED_KIND, 0).unwrap()
    }

    fn ranges(family: u64, p: u64, x: u64) -> Vec<u64> {
        if family == 14 {
            vec![10 * p, x + 1, x + 1, 100 * p]
        } else {
            [198, 198, 10 * p]
                .into_iter()
                .chain(std::iter::repeat_n(99, p as usize + 3))
                .chain([198, 2 * p, 2 * p, 2 * p])
                .collect()
        }
    }

    struct Scripted {
        base: Job<RuleJobs>,
        level: u8,
        picks: Vec<(u64, u32)>,
    }

    impl JobSource for Scripted {
        type Key = Vec<(u64, u32)>;
        type Refusal = <RuleJobs as JobSource>::Refusal;

        fn resolve(&self, position: u64) -> Result<ResolvedJob<Self::Key>, Self> {
            assert_eq!(position, self.base.position());
            let job = self.base.resolved();
            Ok(ResolvedJob {
                key: self.picks.clone(),
                seed: job.seed,
                family: job.family,
                generator: job.generator,
                level: self.level,
                factor: job.factor,
                ordinal: job.ordinal,
                reservations: job.reservations,
            })
        }

        fn family_not_implemented(family: u64, generator: u16) -> Self::Refusal {
            RuleJobs::family_not_implemented(family, generator)
        }

        fn word(_: &Self::Key, _: u8, _: u32) -> nacre_codec::Hash {
            panic!("quantities use only picks")
        }

        fn pick(
            picks: &Self::Key,
            stream: u8,
            index: u32,
            range: u64,
        ) -> std::result::Result<u32, nacre_codec::Error> {
            let (expected, offset) = picks[index as usize];
            assert_eq!((stream, range), (0, expected));
            Ok(offset)
        }
    }

    fn prescribed_job(family: u64, level: u8, fields: &[i64]) -> Job<Scripted> {
        let p = u64::from(level) + 3;
        let ranges = ranges(family, p, fields[0] as u64);
        assert_eq!(ranges.len(), fields.len());
        let picks = ranges
            .into_iter()
            .zip(fields.iter().copied())
            .enumerate()
            .map(|(index, (range, value))| {
                let offset = match (family, index) {
                    (14, 1) => {
                        assert_eq!(value % 2, 0);
                        value / 2 - 1
                    }
                    (14, 2) => value,
                    (15, 0 | 1) => value + 99 - i64::from(value > 0),
                    (15, index) if index == p as usize + 6 => value + 99 - i64::from(value > 0),
                    (15, index) if index > p as usize + 6 => {
                        value + p as i64 - i64::from(value > 0)
                    }
                    _ => value - 1,
                };
                assert!((0..range as i64).contains(&offset));
                (range, offset as u32)
            })
            .collect();
        let base = band_job(family, level);
        let position = base.position();
        Job::validate(
            &Scripted { base, level, picks },
            position,
            GENERATED_KIND,
            0,
        )
        .unwrap()
    }

    #[derive(Default)]
    struct Decoder {
        expanded_thinking: usize,
    }

    impl SpanDecoder for Decoder {
        fn decode_span(&self, ids: &[u32], remaining: usize) -> nacre_text::Result<String> {
            if ids == [94] {
                if self.expanded_thinking > remaining {
                    return Err(nacre_text::Error::Invalid("fixture byte limit"));
                }
                return Ok(" ".repeat(self.expanded_thinking));
            }
            if ids.len() > remaining {
                return Err(nacre_text::Error::Invalid("fixture byte limit"));
            }
            let bytes = ids
                .iter()
                .map(|&id| match id {
                    0..=93 => Ok(b'!' + id as u8),
                    95 => Ok(0xc3),
                    96 => Ok(0xa9),
                    _ => Err(nacre_text::Error::UndecodableId(id)),
                })
                .collect::<nacre_text::Result<Vec<_>>>()?;
            String::from_utf8(bytes).map_err(|error| nacre_text::Error::Utf8(error.utf8_error()))
        }
    }

    fn parse(text: &str) -> Vec<i64> {
        text.split(',')
            .map(|value| value.parse().unwrap())
            .collect()
    }

    fn spell(text: &str, stop: u32) -> Vec<u32> {
        answer_witness::<()>(text, fixture_space(), stop).unwrap()
    }

    fn replay<R: JobSource>(job: &Job<R>, ids: &[u32], verdict: Verdict) -> Counters
    where
        R::Refusal: std::fmt::Debug + PartialEq,
    {
        let mut counters = Counters::default();
        assert_eq!(
            history::replay(job, &Decoder::default(), ids, verdict, &mut counters),
            Ok(verdict)
        );
        counters
    }

    fn check_script(family: u64, level: u8, prompt: &str, pass: &str) -> (Job<Scripted>, Counters) {
        let (_, payload) = prompt.split_once(',').unwrap();
        let job = prescribed_job(family, level, &parse(payload));
        let expected = [154822, 154824, 154827]
            .into_iter()
            .chain(prompt.bytes().map(|byte| u32::from(byte - b'!')))
            .chain([154828, 154841])
            .collect::<Vec<_>>();
        let (actual, _) = families::build(&job, &mut BuildUsage::default()).unwrap();
        assert_eq!(expected, actual);
        let answer = spell(pass, END_OF_TEXT);
        assert_eq!(
            families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap(),
            answer
        );
        let counters = replay(&job, &answer, Verdict::Pass);
        (job, counters)
    }

    #[test]
    fn protocol_work_limits_at_every_band() {
        super::super::integration_tests::assert_protocol_work_limits(&[14, 15]);
    }

    #[test]
    fn worked_chemistry_examples() {
        for (prompt, pass, fail) in [
            ("180,1,4,0,16", "1,2,1,2,44,1,-4,1", "2,4,2,4,44,1,-4,1"),
            ("180,2,6,0,15", "2,7,4,6,44,1,-3,1", "2,7,4,6,88,1,-3,1"),
            ("180,3,4,3,1", "2,5,6,4,3,2,2,3", "2,5,6,4,3,2,-2,3"),
        ] {
            let (job, _) = check_script(14, 0, prompt, pass);
            replay(&job, &spell(fail, END_OF_TEXT), Verdict::Fail);
        }
    }

    #[test]
    fn worked_physics_examples() {
        for (prompt, pass, fail) in [
            (
                "188,1,2,3,12,1,2,3,1,1,-1,1,2,-1",
                "12,1,0,1,0,0,2,1,0,0,0,1,0,1,0,1,-1,0,1,0,0,0",
                "12,1,0,1,0,0,2,1,0,0,0,1,0,1,0,1,1,0,1,0,0,0",
            ),
            (
                "188,-3,1,1,5,1,1,1,2,1,2,-2,1,3",
                "-5,2,0,1,0,0,5,3,0,0,0,1,-4,3,0,1,-1,0,-2,1,5,0",
                "-5,2,0,1,0,0,5,3,0,0,0,1,-4,3,0,1,-1,0,-2,1,-3,0",
            ),
            (
                "188,4,-2,4,7,2,3,5,3,1,-4,3,-3,-2",
                "0,1,0,1,0,0,7,10,0,0,0,1,2,1,0,1,-1,0,3,1,-9,0",
                "0,1,0,1,0,0,7,10,0,0,0,1,0,1,0,1,-1,0,3,1,-9,0",
            ),
        ] {
            let (job, _) = check_script(15, 0, prompt, pass);
            replay(&job, &spell(fail, END_OF_TEXT), Verdict::Fail);
        }
    }

    #[test]
    fn largest_band_rejects_each_single_field_mutation() {
        for (family, prompt, pass) in [
            (
                14,
                "187,100,202,0,1000",
                "2,301,200,202,2200000,701,-101,50",
            ),
            (
                14,
                "187,100,202,100,1000",
                "2,201,200,202,2200000,1501,-1,50",
            ),
            (14, "187,100,200,100,1000", "1,100,100,100,4400,3,0,1"),
            (
                15,
                "195,-99,-99,100,99,99,99,99,99,99,99,99,99,99,99,99,99,99,-10,10,-10",
                "-504900,1,0,1,0,0,1,10,0,0,0,1,0,1,0,1,-1,0,-10,-20,30,0",
            ),
            (
                15,
                "195,-99,99,99,98,98,99,99,99,99,99,99,99,99,99,99,98,97,10,-10,10",
                "950697,2,0,1,0,0,98,989,0,0,0,1,-295,197,0,1,-1,0,10,20,-30,0",
            ),
        ] {
            let (job, good) = check_script(family, 7, prompt, pass);
            let fields = parse(pass);
            for index in 0..fields.len() {
                let mut changed = fields.clone();
                changed[index] += 1;
                let changed = changed
                    .iter()
                    .map(i64::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                let bad = replay(&job, &spell(&changed, END_OF_TEXT), Verdict::Fail);
                assert_eq!(
                    bad.check.scalar_visits, good.check.scalar_visits,
                    "field {index}"
                );
                assert_eq!(
                    bad.check.arithmetic_cells, good.check.arithmetic_cells,
                    "field {index}"
                );
            }
            report_peak(family, 7, "extreme", &good);
        }
    }

    fn report_peak(family: u64, level: u8, case: &str, counters: &Counters) {
        println!(
            "{case} {family} e={level}: picks={}, swaps={}, input={}, witness={}, bytes={}, build cells/visits={}/{}, check cells/visits={}/{}",
            counters.build.draws.words,
            counters.build.draws.swap_entries,
            counters.build.stage.input_ids,
            counters.check.output_ids,
            counters.check.decoded_bytes,
            counters.build.stage.arithmetic_cells,
            counters.build.stage.scalar_visits,
            counters.check.arithmetic_cells,
            counters.check.scalar_visits
        );
    }

    #[test]
    fn pick_populations_bounds_and_witness_at_every_band() {
        for family in FAMILIES {
            for (level, factor) in (0..=7).zip(FACTORS) {
                let p = usize::from(level) + 3;
                let job = band_job(family, level);
                let limits = job.resolved().reservations;
                assert_eq!(job.context().factor() as usize, factor);
                assert_eq!(limits.input, InputLimit::AtMost(512 * factor));
                assert_eq!(limits.output_ids, 128 * factor);
                assert_eq!(limits.decoded_bytes, 8192 * factor);
                assert_eq!(limits.build_work, 134_217_728 * factor as u128);
                assert_eq!(limits.check_work, limits.build_work);

                let trace = RefCell::new(Vec::new());
                let mut streams = Streams::new(&job);
                streams.observe_draws(|draw| trace.borrow_mut().push(draw));
                let mut input = InputSink::new(limits.input);
                let state =
                    build(&job, &mut streams, &mut input, &mut StageUsage::default()).unwrap();
                let usage = streams.usage();
                drop(streams);
                let ids = input.into_ids::<()>().unwrap();
                let x = if family == 14 {
                    u64::from(RuleJobs::pick(&job.resolved().key, 0, 0, 10 * p as u64).unwrap()) + 1
                } else {
                    0
                };
                let expected = ranges(family, p as u64, x)
                    .into_iter()
                    .enumerate()
                    .map(|(index, range)| Draw {
                        stream: 0,
                        index: index as u32,
                        range: Some(range),
                    })
                    .collect::<Vec<_>>();
                assert_eq!(trace.into_inner(), expected);
                let words = if family == 14 { 4 } else { p as u32 + 10 };
                assert_eq!(
                    usage,
                    DrawUsage {
                        words,
                        swap_entries: 0
                    }
                );

                let witness = witness_for::<()>(&state, fixture_space()).unwrap();
                assert_eq!(
                    witness,
                    families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap()
                );
                assert!(ids.len() <= limits.input.ids().min(128 + 4 * p * p));
                assert!(ids.len() <= if family == 14 { 25 } else { 45 + 3 * p });
                let common = (30 * p + 20)
                    .max(5 * p * p + 2)
                    .max(7 * p * (p + 1) / 2 + 5);
                assert!(witness.len() <= limits.output_ids.min(common).min(96.max(6 * p + 18)));
                assert!(witness.len() <= if family == 14 { 37 } else { 69 });
                let counters = replay(&job, &witness, Verdict::Pass);
                assert_eq!(counters.build.draws, usage);
                assert_eq!(counters.check.decoded_bytes, witness.len() - 2);
                assert_eq!(counters.build.stage.scalar_visits, 2 * words);
                assert_eq!(counters.build.stage.arithmetic_cells, words as usize + 8);
                let (cells, visits) = if family == 14 {
                    (86, 520)
                } else {
                    (92 + p, 790 + p as u32)
                };
                assert!(counters.check.arithmetic_cells <= cells);
                assert!(counters.check.scalar_visits <= visits);
                report_peak(family, level, "seeded", &counters);
            }
        }
    }

    #[test]
    fn history_and_input_limits_at_every_band() {
        for family in FAMILIES {
            for level in 0..=7 {
                let job = band_job(family, level);
                let limits = job.resolved().reservations;
                let (frame, _) = families::build(&job, &mut BuildUsage::default()).unwrap();
                let witness =
                    families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
                for delta in [-1, 0, 1] {
                    let local_cap = frame.len().checked_add_signed(delta).unwrap();
                    let mut sink = InputSink::new(InputLimit::AtMost(local_cap));
                    let result = build(
                        &job,
                        &mut Streams::new(&job),
                        &mut sink,
                        &mut StageUsage::default(),
                    );
                    if delta < 0 {
                        assert!(matches!(
                            result,
                            Err(Error::InvalidRules("scripted input length"))
                        ));
                        assert!(sink.is_empty());
                    } else {
                        assert!(result.is_ok());
                        assert_eq!(sink.into_ids::<()>().unwrap(), frame);
                    }

                    let input_size = limits.input.ids().checked_add_signed(delta).unwrap();
                    let mut sink = InputSink::new(limits.input);
                    sink.extend::<()>(&frame).unwrap();
                    let padding = vec![0; input_size - frame.len()];
                    if delta <= 0 {
                        sink.extend::<()>(&padding).unwrap();
                        assert_eq!(sink.into_ids::<()>().unwrap().len(), input_size);
                    } else {
                        assert_eq!(
                            sink.extend::<()>(&padding),
                            Err(Error::InvalidRules("scripted input length"))
                        );
                        assert_eq!(sink.len(), frame.len());
                    }

                    let verdict = if delta <= 0 {
                        Verdict::Pass
                    } else {
                        Verdict::Fail
                    };
                    let output_size = limits.output_ids.checked_add_signed(delta).unwrap();
                    let mut ids = vec![0; output_size - witness.len()];
                    ids.extend_from_slice(&witness);
                    let mut script = ids.iter().copied();
                    let mut counters = Counters::default();
                    let (generated, actual) = history::greedy(
                        &job,
                        &Decoder::default(),
                        |_| Ok(script.next().expect("Greedy exceeded script")),
                        &mut counters,
                    )
                    .unwrap();
                    assert_eq!(actual, verdict);
                    assert_eq!(generated, ids[..output_size.min(limits.output_ids)]);
                    assert_eq!(counters.check.output_ids, generated.len());
                    assert_eq!(counters.check.input_ids, frame.len());
                    assert_eq!(counters.check.turns, 1);
                    assert_eq!(script.next(), (delta > 0).then_some(END_OF_TEXT));
                    if delta > 0 {
                        assert_eq!(
                            history::replay(
                                &job,
                                &Decoder::default(),
                                &ids,
                                verdict,
                                &mut Counters::default()
                            ),
                            Err(Error::InvalidCommitment("generated history shape"))
                        );
                    }

                    let byte_size = limits.decoded_bytes.checked_add_signed(delta).unwrap();
                    let decoder = Decoder {
                        expanded_thinking: byte_size - (witness.len() - 2),
                    };
                    let ids = [94]
                        .into_iter()
                        .chain(witness.iter().copied())
                        .collect::<Vec<_>>();
                    let mut counters = Counters::default();
                    assert_eq!(
                        history::replay(&job, &decoder, &ids, verdict, &mut counters),
                        Ok(verdict)
                    );
                    assert_eq!(
                        counters.check.decoded_bytes,
                        if delta <= 0 {
                            byte_size
                        } else {
                            decoder.expanded_thinking
                        }
                    );
                }
            }
        }
    }

    #[test]
    fn full_work_grants_for_both_phases_at_every_band() {
        let registry = shadow_registry();
        let base = base_receipt([7; 32]);
        let parameters = ParameterTable::active();
        for (level, factor) in (0..=7).zip(FACTORS) {
            let plan = Plan::new(&registry, 2, vec![level; registry.families().len()]).unwrap();
            let draw = OutcomeDraw {
                base: base.clone(),
                plan: plan.clone(),
            };
            let schedule = plan.schedule(&registry).unwrap();
            for family in FAMILIES {
                let band = schedule
                    .bands()
                    .iter()
                    .find(|band| band.family().id == family && band.level() == level)
                    .unwrap();
                let required = 134_217_728 * factor as u128;
                for available in required - 1..=required + 1 {
                    for grants in [[available, required], [required, available]] {
                        let source =
                            RuleJobs::new(&registry, &draw, &base, &plan, &parameters, grants)
                                .unwrap();
                        let result =
                            Job::validate(&source, band.first(), GENERATED_KIND, 0).map(|job| {
                                let limits = job.context().reservations();
                                [limits.build_work, limits.check_work]
                            });
                        let expected = if available < required {
                            Err(Error::InvalidRules("outcome work reservation"))
                        } else {
                            Ok([required; 2])
                        };
                        assert_eq!(
                            result, expected,
                            "family {family} e={level}, grants={grants:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn draw_visit_and_scratch_limits_at_every_band() {
        for family in FAMILIES {
            for level in 0..=7 {
                let job = band_job(family, level);
                let limits = WorkLimits::for_family(family);
                let visit_limit = limits.scalar_visits.unwrap();
                let cell_limit = limits.arithmetic_cells.unwrap();
                let input_limit = job.resolved().reservations.input;
                let witness =
                    families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
                let answer = Decoder::default()
                    .decode_span(&witness[1..witness.len() - 1], 96)
                    .unwrap();
                let baseline = replay(&job, &witness, Verdict::Pass);

                for delta in [-1, 0, 1] {
                    let words = limits.words.checked_add_signed(delta).unwrap();
                    let start_words = words - baseline.build.draws.words;
                    let mut streams = Streams::new(&job);
                    for _ in 0..start_words {
                        streams.word(1).unwrap();
                    }
                    let mut sink = InputSink::new(input_limit);
                    let result = build(&job, &mut streams, &mut sink, &mut StageUsage::default());
                    if delta <= 0 {
                        assert!(result.is_ok());
                        assert_eq!(streams.usage().words, words);
                    } else {
                        assert!(matches!(
                            result,
                            Err(Error::InvalidRules("generated word limit"))
                        ));
                        assert_eq!(streams.usage().words, start_words);
                        assert!(sink.is_empty());
                    }

                    let visits = visit_limit.checked_add_signed(delta).unwrap();
                    let cells = cell_limit.checked_add_signed(delta as isize).unwrap();
                    let mut visits_usage = StageUsage {
                        scalar_visits: visits - baseline.build.stage.scalar_visits,
                        ..StageUsage::default()
                    };
                    let mut cells_usage = StageUsage {
                        arithmetic_cells: cells,
                        ..StageUsage::default()
                    };
                    for (usage, error) in [
                        (&mut visits_usage, "scalar visit limit"),
                        (&mut cells_usage, "arithmetic scratch limit"),
                    ] {
                        let mut streams = Streams::new(&job);
                        let mut sink = InputSink::new(input_limit);
                        let result = build(&job, &mut streams, &mut sink, usage);
                        if delta <= 0 {
                            assert!(result.is_ok());
                        } else {
                            assert!(
                                matches!(result, Err(Error::InvalidRules(message)) if message == error)
                            );
                            assert_eq!(streams.usage(), DrawUsage::default());
                            assert!(sink.is_empty());
                        }
                    }
                    if delta <= 0 {
                        assert_eq!(visits_usage.scalar_visits, visits);
                        assert_eq!(cells_usage.arithmetic_cells, cells);
                    }

                    let mut visits_usage = StageUsage {
                        scalar_visits: visits - baseline.check.scalar_visits,
                        ..StageUsage::default()
                    };
                    let mut cells_usage = StageUsage {
                        arithmetic_cells: cells,
                        ..StageUsage::default()
                    };
                    for (usage, error) in [
                        (&mut visits_usage, "scalar visit limit"),
                        (&mut cells_usage, "arithmetic scratch limit"),
                    ] {
                        let (_, attempt) =
                            families::build(&job, &mut BuildUsage::default()).unwrap();
                        let result = attempt.check_turn(TurnInput::Answer(&answer), usage);
                        if delta <= 0 {
                            assert!(matches!(result, Ok(Turn::Pass)));
                        } else {
                            assert!(
                                matches!(result, Err(Error::InvalidRules(message)) if message == error)
                            );
                            assert!(usage.scalar_visits <= visit_limit);
                        }
                    }
                    if delta <= 0 {
                        assert_eq!(visits_usage.scalar_visits, visits);
                        assert_eq!(cells_usage.arithmetic_cells, cells);
                    }
                }
            }
        }
    }

    #[test]
    fn resistance_count_and_state_context_are_checked() {
        let job = band_job(15, 7);
        let context = job.context();
        assert_eq!(parameter(&context), Ok(10));
        let other_level = band_job(15, 6);
        assert_eq!(parameter(&other_level.context()), Ok(9));
        for other in [other_level, band_job(14, 7)] {
            let state = build(
                &job,
                &mut Streams::new(&job),
                &mut InputSink::new(context.reservations().input),
                &mut StageUsage::default(),
            )
            .unwrap();
            let mut work = StageUsage::default();
            assert!(matches!(
                check_turn(&other.context(), state, TurnInput::Answer(""), &mut work),
                Err(Error::InvalidRules("quantity state context"))
            ));
            assert_eq!(work, StageUsage::default());
        }
        let position = job.position();
        let invalid = Job::validate(
            &Scripted {
                base: job,
                level: 8,
                picks: Vec::new(),
            },
            position,
            GENERATED_KIND,
            0,
        )
        .unwrap();
        let mut streams = Streams::new(&invalid);
        let mut input = InputSink::new(invalid.context().reservations().input);
        let mut work = StageUsage::default();
        assert!(matches!(
            build(&invalid, &mut streams, &mut input, &mut work),
            Err(Error::InvalidRules("quantity level"))
        ));
        assert!(input.is_empty());
        assert_eq!(streams.usage(), DrawUsage::default());
        assert_eq!(work, StageUsage::default());
    }

    #[test]
    fn framing_canonical_rationals_and_history_claims() {
        for family in FAMILIES {
            let job = band_job(family, 0);
            let good =
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
            let text = Decoder::default()
                .decode_span(&good[1..good.len() - 1], 96)
                .unwrap();
            replay(&job, &spell(&text, USER), Verdict::Pass);
            let utf8_thinking = [95, 96]
                .into_iter()
                .chain(good.iter().copied())
                .collect::<Vec<_>>();
            replay(&job, &utf8_thinking, Verdict::Pass);
            for bad in [
                vec![END_OF_TEXT],
                good[1..].to_vec(),
                [THINK_CLOSE]
                    .into_iter()
                    .chain(good.iter().copied())
                    .collect(),
                [95].into_iter().chain(good.iter().copied()).collect(),
                [97].into_iter().chain(good.iter().copied()).collect(),
                good[..good.len() - 1]
                    .iter()
                    .copied()
                    .chain([OBSERVATION])
                    .collect(),
            ] {
                replay(&job, &bad, Verdict::Fail);
            }
            let (_, rest) = text.split_once(',').unwrap();
            for bad in [
                format!("+{text}"),
                format!("0{text}"),
                format!("{text},"),
                format!("{text} "),
                format!("-0,{rest}"),
                format!("9223372036854775808,{rest}"),
                rest.to_owned(),
            ] {
                replay(&job, &spell(&bad, END_OF_TEXT), Verdict::Fail);
            }
            let rational_index = if family == 14 { 4 } else { 0 };
            let fields = parse(&text);
            for scale in [2, -1, 0] {
                let mut bad = fields.clone();
                bad[rational_index] *= scale;
                bad[rational_index + 1] *= scale;
                let bad = bad.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
                replay(&job, &spell(&bad, END_OF_TEXT), Verdict::Fail);
            }
            // Greedy retains a true missing-stop attempt through the last ID.
            let cap = job.context().reservations().output_ids;
            let missing_stop = good[..good.len() - 1]
                .iter()
                .copied()
                .chain(std::iter::repeat(0))
                .take(cap)
                .collect::<Vec<_>>();
            let mut script = missing_stop.iter().copied();
            assert_eq!(
                history::greedy(
                    &job,
                    &Decoder::default(),
                    |_| Ok(script.next().unwrap()),
                    &mut Counters::default()
                ),
                Ok((missing_stop, Verdict::Fail))
            );

            let extended = good.iter().copied().chain([0]).collect::<Vec<_>>();
            for (ids, claimed, error) in [
                (
                    &good[..good.len() - 1],
                    Verdict::Pass,
                    "truncated generated history",
                ),
                (&extended, Verdict::Pass, "extended generated history"),
                (&good, Verdict::Fail, "generated verdict"),
            ] {
                assert_eq!(
                    history::replay(
                        &job,
                        &Decoder::default(),
                        ids,
                        claimed,
                        &mut Counters::default()
                    ),
                    Err(Error::InvalidCommitment(error))
                );
            }
        }
    }
}
