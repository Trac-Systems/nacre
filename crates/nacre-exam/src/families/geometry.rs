//! Coordinate geometry and two-variable resource optimization.

use std::cmp::Reverse;

use super::{
    Error, InputSink, Job, JobContext, JobSource, Result, Signed, StageUsage, Streams, Turn,
    TurnInput, math, notation,
};

const MAX_POINTS: usize = 10;
const MAX_ANSWER_FIELDS: usize = 1 + 2 * MAX_POINTS;
const AXES: [[i64; 3]; 2] = [[1, 0, 0], [0, 1, 0]];

pub(super) struct State(Problem);

enum Problem {
    Geometry {
        line: [i64; 3],
        points: Vec<[i64; 2]>,
    },
    Optimization {
        rows: Vec<[i64; 3]>,
        objective: [i64; 2],
    },
}

fn point_count(level: u8) -> Option<usize> {
    let count = 3 + usize::from(level);
    (count <= MAX_POINTS).then_some(count)
}

pub(super) fn build<R: JobSource>(
    job: &Job<R>,
    streams: &mut Streams<'_, R>,
    input: &mut InputSink,
    usage: &mut StageUsage,
) -> Result<State, R> {
    let context = job.context();
    let p = point_count(context.level()).ok_or(Error::InvalidRules("geometry level"))?;
    let problem = match context.family() {
        7 => {
            math::record_work(&context, usage, 0, (2 * p + 3) as u32)?;
            let line = [streams.s(0, 99)?, streams.s(0, 99)?, streams.s(0, 99)?];
            let mut points = Vec::with_capacity(p);
            for _ in 0..p {
                points.push([streams.s(0, 99)?, streams.s(0, 99)?]);
            }
            notation::prompt(
                job,
                line.into_iter().chain(points.iter().flatten().copied()),
                input,
            )?;
            Problem::Geometry { line, points }
        }
        28 => {
            math::record_work(&context, usage, 0, (3 * p + 2) as u32)?;
            let mut rows = Vec::with_capacity(p);
            for _ in 0..p {
                rows.push([
                    streams.p(0, 20)? as i64,
                    streams.p(0, 20)? as i64,
                    streams.p(0, 99)? as i64,
                ]);
            }
            let objective = [streams.p(0, 20)? as i64, streams.p(0, 20)? as i64];
            notation::prompt(job, rows.iter().flatten().copied().chain(objective), input)?;
            Problem::Optimization { rows, objective }
        }
        _ => return Err(context.refusal()),
    };
    Ok(State(problem))
}

pub(super) fn check_turn<R: JobSource>(
    job: &JobContext<'_, R>,
    state: State,
    input: TurnInput<'_>,
    usage: &mut StageUsage,
) -> Result<Turn<State>, R> {
    let TurnInput::Answer(answer) = input else {
        return Ok(Turn::Fail);
    };
    let arity = state.0.arity();
    math::record_work(job, usage, MAX_ANSWER_FIELDS, arity as u32)?;
    let mut submitted = [0; MAX_ANSWER_FIELDS];
    if !notation::integer_list(job, answer, &mut submitted[..arity])? {
        return Ok(Turn::Fail);
    }

    let answer_cells = 2 * MAX_ANSWER_FIELDS;
    math::record_work(job, usage, answer_cells, 0)?;
    let mut expected = [0; MAX_ANSWER_FIELDS];
    state
        .0
        .solve(job, &mut expected[..arity], answer_cells, usage)?;
    Ok(if submitted[..arity] == expected[..arity] {
        Turn::Pass
    } else {
        Turn::Fail
    })
}

impl Problem {
    fn arity(&self) -> usize {
        match self {
            Self::Geometry { points, .. } => 1 + 2 * points.len(),
            Self::Optimization { .. } => 6,
        }
    }

    fn solve<R: JobSource>(
        &self,
        job: &JobContext<'_, R>,
        fields: &mut [i64],
        answer_cells: usize,
        usage: &mut StageUsage,
    ) -> Result<(), R> {
        match self {
            Self::Geometry { line, points } => {
                distances(job, *line, points, fields, answer_cells, usage)
            }
            Self::Optimization { rows, objective } => {
                optimum(job, rows, *objective, fields, answer_cells, usage)
            }
        }
    }
}

fn signed(value: i64) -> Signed {
    Signed::new(value < 0, u128::from(value.unsigned_abs()))
}

fn negate(value: Signed) -> Signed {
    Signed::new(!value.is_negative(), value.magnitude())
}

fn determinant<R: JobSource>(
    job: &JobContext<'_, R>,
    [a, b]: [Signed; 2],
    [c, d]: [Signed; 2],
) -> Result<Signed, R> {
    math::add(
        job,
        math::multiply(job, a, d)?,
        negate(math::multiply(job, b, c)?),
    )
}

fn dot<R: JobSource>(
    job: &JobContext<'_, R>,
    [a, b]: [Signed; 2],
    [x, y]: [Signed; 2],
) -> Result<Signed, R> {
    math::add(job, math::multiply(job, a, x)?, math::multiply(job, b, y)?)
}

fn answer_field<R: JobSource>(value: Signed) -> Result<i64, R> {
    i64::try_from(value).map_err(|_| Error::InvalidRules("geometry answer field"))
}

fn rational_fields<R: JobSource>(
    job: &JobContext<'_, R>,
    numerator: Signed,
    denominator: Signed,
    live_cells: usize,
    usage: &mut StageUsage,
) -> Result<[i64; 2], R> {
    let (numerator, denominator) =
        math::reduce(job, numerator, denominator.magnitude(), live_cells, usage)?;
    Ok([
        answer_field::<R>(numerator)?,
        answer_field::<R>(Signed::new(false, denominator))?,
    ])
}

fn distances<R: JobSource>(
    job: &JobContext<'_, R>,
    [a, b, c]: [i64; 3],
    points: &[[i64; 2]],
    fields: &mut [i64],
    answer_cells: usize,
    usage: &mut StageUsage,
) -> Result<(), R> {
    // Allow the coefficients, offsets, denominator and arithmetic temporaries
    // alongside the answer buffers. Reduction adds its own scratch.
    let live_cells = answer_cells + 24;
    math::record_work(job, usage, live_cells, points.len() as u32)?;
    let [x0, y0] = points[0].map(signed);
    let offset = |[x, y]: [i64; 2]| -> Result<[Signed; 2], R> {
        Ok([
            math::add(job, signed(x), negate(x0))?,
            math::add(job, signed(y), negate(y0))?,
        ])
    };
    fields[0] = answer_field::<R>(determinant(job, offset(points[1])?, offset(points[2])?)?)?;

    let normal = [signed(a), signed(b)];
    let denominator = dot(job, normal, normal)?;
    let (pairs, _) = fields[1..].as_chunks_mut::<2>();
    for (&point, pair) in points.iter().zip(pairs) {
        let residual = math::add(job, dot(job, normal, point.map(signed))?, signed(c))?;
        let square = math::multiply(job, residual, residual)?;
        *pair = rational_fields(job, square, denominator, live_cells, usage)?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Vertex {
    x: Signed,
    y: Signed,
    score: Signed,
    denominator: Signed,
}

impl Vertex {
    fn scaled_key<R: JobSource>(
        self,
        job: &JobContext<'_, R>,
        scale: Signed,
    ) -> Result<(u128, Reverse<u128>, Reverse<u128>), R> {
        Ok((
            math::multiply(job, self.score, scale)?.magnitude(),
            Reverse(math::multiply(job, self.x, scale)?.magnitude()),
            Reverse(math::multiply(job, self.y, scale)?.magnitude()),
        ))
    }
}

fn optimum<R: JobSource>(
    job: &JobContext<'_, R>,
    rows: &[[i64; 3]],
    objective: [i64; 2],
    fields: &mut [i64],
    answer_cells: usize,
    usage: &mut StageUsage,
) -> Result<(), R> {
    // Allow both vertices, the two active boundaries, cross products and
    // arithmetic temporaries alongside the answer buffers.
    let live_cells = answer_cells + 40;
    let count = rows.len() + AXES.len();
    let pairs = count * (count - 1) / 2;
    math::record_work(job, usage, live_cells, (count + pairs) as u32)?;

    let zero = signed(0);
    let mut best = Vertex {
        x: zero,
        y: zero,
        score: zero,
        denominator: signed(1),
    };
    let objective = objective.map(signed);
    let boundaries = rows.iter().copied().chain(AXES);
    for (i, first) in boundaries.clone().enumerate() {
        let [a, b, c] = first.map(signed);
        for second in boundaries.clone().skip(i + 1) {
            let [d, e, f] = second.map(signed);
            let det = determinant(job, [a, b], [d, e])?;
            if det == zero {
                continue;
            }

            // Cramer's rule gives both coordinates over the same denominator.
            let nx = determinant(job, [c, b], [f, e])?;
            let ny = determinant(job, [a, c], [d, f])?;
            let x = Signed::new(nx.is_negative() ^ det.is_negative(), nx.magnitude());
            let y = Signed::new(ny.is_negative() ^ det.is_negative(), ny.magnitude());
            if x.is_negative() || y.is_negative() {
                continue;
            }

            let denominator = Signed::new(false, det.magnitude());
            math::record_work(job, usage, live_cells, rows.len() as u32)?;
            let mut feasible = true;
            for row in rows {
                let [a, b, c] = row.map(signed);
                let lhs = dot(job, [a, b], [x, y])?;
                let rhs = math::multiply(job, c, denominator)?;
                feasible &= lhs.magnitude() <= rhs.magnitude();
            }
            if feasible {
                let candidate = Vertex {
                    x,
                    y,
                    score: dot(job, objective, [x, y])?,
                    denominator,
                };
                if candidate.scaled_key(job, best.denominator)?
                    > best.scaled_key(job, candidate.denominator)?
                {
                    best = candidate;
                }
            }
        }
    }

    math::record_work(job, usage, live_cells, 3)?;
    let (pairs, _) = fields.as_chunks_mut::<2>();
    for (numerator, pair) in [best.x, best.y, best.score].into_iter().zip(pairs) {
        *pair = rational_fields(job, numerator, best.denominator, live_cells, usage)?;
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn witness<R: JobSource>(
    job: &Job<R>,
    space: super::SpaceId,
    usage: &mut super::BuildUsage,
) -> Result<Vec<u32>, R> {
    let mut streams = Streams::new(job);
    let mut input = InputSink::new(job.resolved().reservations.input);
    let problem = build(job, &mut streams, &mut input, &mut usage.stage);
    usage.draws = streams.usage();
    let State(problem) = problem?;
    usage.stage.input_ids = input.len();

    let mut fields = [0; MAX_ANSWER_FIELDS];
    let fields = &mut fields[..problem.arity()];
    problem.solve(&job.context(), fields, MAX_ANSWER_FIELDS, &mut usage.stage)?;
    let answer = fields
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(",");
    super::answer_witness(&answer, space, nacre_text::END_OF_TEXT)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use nacre_text::{END_OF_TEXT, OBSERVATION, THINK_CLOSE, USER};

    use super::*;
    use crate::families::{
        self, BuildUsage, Counters, Draw, GENERATED_KIND, InputLimit, ResolvedJob, SpanDecoder,
        Verdict, WorkLimits,
        api::test_support::{RuleJobs, shadow_jobs, shadow_registry},
        history,
        notation::fixture_space,
    };

    const FACTORS: [usize; 8] = [1, 2, 4, 8, 16, 32, 64, 126];

    fn band_job(family: u64, level: u8) -> Job<RuleJobs> {
        let registry = shadow_registry();
        let jobs = shadow_jobs(&registry, 2, level);
        let band = jobs
            .schedule()
            .bands()
            .iter()
            .find(|band| band.family().id == family && band.level() == level)
            .unwrap();
        Job::validate(&jobs, band.first(), GENERATED_KIND, 0).unwrap()
    }

    fn draw_ranges(family: u64, p: usize) -> Vec<u64> {
        if family == 7 {
            vec![198; 2 * p + 3]
        } else {
            (0..p).flat_map(|_| [20, 20, 99]).chain([20, 20]).collect()
        }
    }

    struct Scripted {
        job: Job<RuleJobs>,
        picks: Vec<(u64, u32)>,
    }

    impl JobSource for Scripted {
        type Key = Vec<(u64, u32)>;
        type Refusal = <RuleJobs as JobSource>::Refusal;

        fn resolve(&self, position: u64) -> Result<ResolvedJob<Self::Key>, Self> {
            assert_eq!(position, self.job.position());
            let job = self.job.resolved();
            Ok(ResolvedJob {
                key: self.picks.clone(),
                seed: job.seed,
                family: job.family,
                generator: job.generator,
                level: job.level,
                factor: job.factor,
                ordinal: job.ordinal,
                reservations: job.reservations,
            })
        }

        fn family_not_implemented(family: u64, generator: u16) -> Self::Refusal {
            RuleJobs::family_not_implemented(family, generator)
        }

        fn word(_: &Self::Key, _: u8, _: u32) -> nacre_codec::Hash {
            panic!("geometry families only use picks")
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

    fn scripted_job(family: u64, level: u8, fields: &[i64]) -> Job<Scripted> {
        let job = band_job(family, level);
        let ranges = draw_ranges(family, 3 + usize::from(level));
        assert_eq!(fields.len(), ranges.len());
        let picks: Vec<_> = ranges
            .into_iter()
            .zip(fields.iter().copied())
            .map(|(range, value)| {
                let offset = if family == 7 {
                    value + 99 - i64::from(value > 0)
                } else {
                    value - 1
                };
                (range, u32::try_from(offset).unwrap())
            })
            .collect();
        let position = job.position();
        Job::validate(&Scripted { job, picks }, position, GENERATED_KIND, 0).unwrap()
    }

    #[derive(Default)]
    struct Decoder {
        thinking_bytes: usize,
    }

    impl SpanDecoder for Decoder {
        fn decode_span(&self, ids: &[u32], remaining: usize) -> nacre_text::Result<String> {
            if ids == [94] {
                if self.thinking_bytes > remaining {
                    return Err(nacre_text::Error::Invalid("fixture byte limit"));
                }
                return Ok(" ".repeat(self.thinking_bytes));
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

    fn spell(answer: &str, stop: u32) -> Vec<u32> {
        families::answer_witness::<()>(answer, fixture_space(), stop).unwrap()
    }

    fn parse_fields(text: &str) -> Vec<i64> {
        text.split(',')
            .map(|value| value.parse().unwrap())
            .collect()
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

    fn worked_examples(family: u64, examples: [(&str, &str, &str); 3]) {
        for (input, pass, fail) in examples {
            let fields = parse_fields(input);
            let job = scripted_job(family, 0, &fields[1..]);
            let (ids, _) = families::build(&job, &mut BuildUsage::default()).unwrap();
            let expected: Vec<_> = [154822, 154824, 154827]
                .into_iter()
                .chain(input.bytes().map(|b| u32::from(b - b'!')))
                .chain([154828, 154841])
                .collect();
            assert_eq!(ids, expected);
            for stop in [END_OF_TEXT, USER] {
                replay(&job, &spell(pass, stop), Verdict::Pass);
                replay(&job, &spell(fail, stop), Verdict::Fail);
            }
        }
    }

    #[test]
    fn protocol_work_limits_at_every_band() {
        super::super::integration_tests::assert_protocol_work_limits(&[7, 28]);
    }

    #[test]
    fn coordinate_geometry_worked_examples() {
        worked_examples(
            7,
            [
                ("124,1,1,-2,1,1,2,1,1,3", "2,0,1,1,2,2,1", "1,0,1,1,2,2,1"),
                (
                    "124,1,-1,1,-1,1,-1,3,2,1",
                    "-6,1,2,9,2,2,1",
                    "6,1,2,9,2,2,1",
                ),
                ("124,2,-1,2,1,1,1,1,-1,-1", "0,9,5,9,5,1,5", "0,9,5,9,5,1,1"),
            ],
        );
    }

    #[test]
    fn resource_optimization_worked_examples() {
        worked_examples(
            28,
            [
                ("292,1,1,5,1,2,7,2,1,7,1,1", "7,3,7,3,14,3", "2,1,2,1,4,1"),
                ("292,1,1,4,2,2,8,3,3,15,2,2", "0,1,4,1,8,1", "4,1,0,1,8,1"),
                ("292,2,1,5,1,1,5,1,2,10,3,1", "5,2,0,1,15,2", "5,2,0,1,15,1"),
            ],
        );
    }

    fn mutations<R: JobSource>(job: &Job<R>, pass: &str)
    where
        R::Refusal: std::fmt::Debug + PartialEq,
    {
        let expected = parse_fields(pass);
        let passed = replay(job, &spell(pass, END_OF_TEXT), Verdict::Pass);
        for (index, &value) in expected.iter().enumerate() {
            for new in [value + 1, i64::MIN, i64::MAX] {
                let mut fields = expected.clone();
                fields[index] = new;
                let mutated = fields
                    .iter()
                    .map(i64::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                let failed = replay(job, &spell(&mutated, END_OF_TEXT), Verdict::Fail);
                assert_eq!(
                    failed.check.scalar_visits, passed.check.scalar_visits,
                    "field {index}"
                );
            }
        }
        let family = job.resolved().family;
        eprintln!(
            "family {family} extreme: input {}, output {}, bytes {}, words {}, check cells {}, check visits {}",
            passed.build.stage.input_ids,
            passed.check.output_ids,
            passed.check.decoded_bytes,
            passed.build.draws.words,
            passed.check.arithmetic_cells,
            passed.check.scalar_visits
        );
    }

    #[test]
    fn extreme_geometry_checks_every_field_and_orientation() {
        let mut fields = vec![99, 99, 99];
        fields.extend([
            -99, -99, 99, -99, -99, 99, 99, 99, 1, -2, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
        ]);
        let job = scripted_job(7, 7, &fields);
        let distances = "38809,2,1,2,1,2,39601,2,0,1,39601,2,39601,2,39601,2,39601,2,39601,2";
        mutations(&job, &format!("39204,{distances}"));
        fields[5..9].rotate_left(2);
        let reversed = scripted_job(7, 7, &fields);
        replay(
            &reversed,
            &spell(&format!("-39204,{distances}"), USER),
            Verdict::Pass,
        );

        let mut collinear = vec![1, 1, -2, 1, 1, 2, 2, 3, 3];
        collinear.extend([1, 1].repeat(7));
        let job = scripted_job(7, 7, &collinear);
        replay(
            &job,
            &spell(&format!("0,0,1,2,1,8,1{}", ",0,1".repeat(7)), END_OF_TEXT),
            Verdict::Pass,
        );
    }

    #[test]
    fn extreme_optimization_checks_every_field_and_parallel_boundaries() {
        let mut fields = vec![20, 1, 99, 1, 20, 99];
        fields.extend([1, 1, 99].repeat(8));
        fields.extend([20, 20]);
        let job = scripted_job(28, 7, &fields);
        mutations(&job, "33,7,33,7,1320,7");
        replay(&job, &spell("0,1,99,20,99,1", USER), Verdict::Fail);

        fields[2] = 1;
        fields[5] = 1;
        let tight = scripted_job(28, 7, &fields);
        replay(&tight, &spell("1,21,1,21,40,21", USER), Verdict::Pass);

        let mut parallel = [1, 1, 1].repeat(MAX_POINTS);
        parallel.extend([1, 1]);
        let parallel = scripted_job(28, 7, &parallel);
        let usage = replay(&parallel, &spell("0,1,1,1,1,1", USER), Verdict::Pass);
        // Six answer fields, twelve boundaries, 66 pairs and ten row checks for each
        // of the 21 nonparallel pairs. Two of the three reductions run GCD.
        assert_eq!(usage.check.scalar_visits, 6 + 12 + 66 + 21 * 10 + 3 + 2);
    }

    #[test]
    fn every_level_matches_draw_order_and_constructs_a_bounded_witness() {
        for family in [7, 28] {
            for (level, factor) in (0..=7).zip(FACTORS) {
                let job = band_job(family, level);
                let limits = job.resolved().reservations;
                let p = 3 + usize::from(level);
                let ranges = draw_ranges(family, p);
                let draws = RefCell::new(Vec::new());
                let (input, draw_usage) = {
                    let mut streams = Streams::new(&job);
                    streams.observe_draws(|draw| draws.borrow_mut().push(draw));
                    let mut input = InputSink::new(limits.input);
                    build(&job, &mut streams, &mut input, &mut StageUsage::default()).unwrap();
                    (input.into_ids::<()>().unwrap(), streams.usage())
                };
                let expected: Vec<_> = ranges
                    .into_iter()
                    .enumerate()
                    .map(|(index, range)| Draw {
                        stream: 0,
                        index: index as u32,
                        range: Some(range),
                    })
                    .collect();
                assert_eq!(draws.into_inner(), expected);
                assert_eq!(draw_usage.words as usize, expected.len());
                assert_eq!(draw_usage.swap_entries, 0);

                let mut construction = BuildUsage::default();
                let ids = families::witness(&job, fixture_space(), &mut construction).unwrap();
                let observed = replay(&job, &ids, Verdict::Pass);
                assert_eq!(observed.build.draws, draw_usage);
                assert_eq!(construction.draws, draw_usage);
                assert_eq!(observed.build.stage.input_ids, input.len());
                assert_eq!(construction.stage.input_ids, input.len());

                let (input_bound, output_bound, answer_fields, solve_visits) = if family == 7 {
                    (8 + 4 * (2 * p + 3), 9 + 16 * p, 1 + 2 * p, 257 * p)
                } else {
                    let count = p + 2;
                    let pairs = count * (count - 1) / 2;
                    (
                        8 + 3 * (3 * p + 2),
                        30,
                        6,
                        count + pairs * (p + 1) + 3 * 257,
                    )
                };
                let family_output = if family == 7 {
                    [6 * (2 * p + 1) + 2, 20 * p + 2, 48, 16 * p + 9]
                        .into_iter()
                        .max()
                        .unwrap()
                } else {
                    44.max(20 * p + 18)
                };
                let common_output = [30 * p + 20, 5 * p * p + 2, 7 * p * (p + 1) / 2 + 5]
                    .into_iter()
                    .max()
                    .unwrap();
                assert_eq!(limits.input, InputLimit::AtMost(512 * factor));
                assert_eq!(limits.output_ids, 128 * factor);
                assert_eq!(limits.decoded_bytes, 8192 * factor);
                assert_eq!(limits.build_work, 134_217_728 * factor as u128);
                assert_eq!(limits.check_work, limits.build_work);
                assert!(input.len() <= input_bound.min(128 + 4 * p * p).min(limits.input.ids()));
                assert!(
                    ids.len()
                        <= output_bound
                            .min(family_output)
                            .min(common_output)
                            .min(limits.output_ids)
                );
                assert_eq!(observed.check.decoded_bytes, ids.len() - 2);
                assert!(observed.check.decoded_bytes <= limits.decoded_bytes);
                assert_eq!(observed.check.turns, 1);
                assert_eq!(observed.build.stage.scalar_visits, draw_usage.words);
                assert!(observed.check.scalar_visits as usize <= answer_fields + solve_visits);
                assert!(construction.stage.scalar_visits as usize <= expected.len() + solve_visits);
                assert!(observed.check.arithmetic_cells <= 87);
                assert!(construction.stage.arithmetic_cells <= 66);
                eprintln!(
                    "family {family} level {level}: input {}, output {}, bytes {}, words {}, build visits {}, witness visits/cells {}/{}, check visits/cells {}/{}",
                    input.len(),
                    ids.len(),
                    observed.check.decoded_bytes,
                    draw_usage.words,
                    observed.build.stage.scalar_visits,
                    construction.stage.scalar_visits,
                    construction.stage.arithmetic_cells,
                    observed.check.scalar_visits,
                    observed.check.arithmetic_cells,
                );
            }
        }
    }

    #[test]
    fn history_enforces_input_output_and_decoded_byte_boundaries_at_each_level() {
        for family in [7, 28] {
            for level in 0..=7 {
                let job = band_job(family, level);
                let limits = job.resolved().reservations;
                let witness =
                    families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
                let input_cap = limits.input.ids();
                let output_cap = limits.output_ids;
                let byte_cap = limits.decoded_bytes;
                for delta in [-1, 0, 1] {
                    let len = input_cap.checked_add_signed(delta).unwrap();
                    let mut sink = InputSink::new(limits.input);
                    let ids = vec![0; len];
                    let result = sink.extend::<()>(&ids);
                    if delta <= 0 {
                        assert_eq!(result, Ok(()));
                        assert_eq!(sink.into_ids::<()>().unwrap().len(), len);
                    } else {
                        assert_eq!(result, Err(Error::InvalidRules("scripted input length")));
                        assert!(sink.is_empty());
                    }

                    let len = output_cap.checked_add_signed(delta).unwrap();
                    let mut ids = vec![0; len - witness.len()];
                    ids.extend_from_slice(&witness);
                    let mut script = ids.iter().copied();
                    let mut usage = Counters::default();
                    let (observed, verdict) = history::greedy(
                        &job,
                        &Decoder::default(),
                        |_| Ok(script.next().expect("Greedy exceeded script")),
                        &mut usage,
                    )
                    .unwrap();
                    assert_eq!(observed, ids[..len.min(output_cap)]);
                    assert_eq!(usage.check.output_ids, len.min(output_cap));
                    assert_eq!(usage.check.turns, 1);
                    if delta <= 0 {
                        assert_eq!(verdict, Verdict::Pass);
                        assert_eq!(script.next(), None);
                    } else {
                        assert_eq!(verdict, Verdict::Fail);
                        assert_eq!(script.next(), Some(END_OF_TEXT));
                        assert_eq!(
                            history::replay(
                                &job,
                                &Decoder::default(),
                                &ids,
                                Verdict::Pass,
                                &mut Counters::default(),
                            ),
                            Err(Error::InvalidCommitment("generated history shape"))
                        );
                    }

                    let len = byte_cap.checked_add_signed(delta).unwrap();
                    let answer_bytes = witness.len() - 2;
                    let decoder = Decoder {
                        thinking_bytes: len - answer_bytes,
                    };
                    let ids: Vec<_> = [94].into_iter().chain(witness.iter().copied()).collect();
                    let verdict = if delta <= 0 {
                        Verdict::Pass
                    } else {
                        Verdict::Fail
                    };
                    let mut usage = Counters::default();
                    assert_eq!(
                        history::replay(&job, &decoder, &ids, verdict, &mut usage),
                        Ok(verdict)
                    );
                    assert_eq!(
                        usage.check.decoded_bytes,
                        if delta <= 0 {
                            len
                        } else {
                            decoder.thinking_bytes
                        }
                    );
                }

                // Exercise the family build with a sink that has just enough
                // space for its actual rendered frame, then one ID less.
                let (frame, _) = families::build(&job, &mut BuildUsage::default()).unwrap();
                for cap in frame.len() - 1..=frame.len() + 1 {
                    let mut sink = InputSink::new(InputLimit::AtMost(cap));
                    let result = build(
                        &job,
                        &mut Streams::new(&job),
                        &mut sink,
                        &mut StageUsage::default(),
                    );
                    if cap >= frame.len() {
                        assert!(result.is_ok());
                        assert_eq!(sink.into_ids::<()>().unwrap(), frame);
                    } else {
                        assert!(matches!(
                            result,
                            Err(Error::InvalidRules("scripted input length"))
                        ));
                        assert!(sink.is_empty());
                    }
                }
            }
        }
    }

    #[test]
    fn trailing_separator_records_parser_scratch() {
        let observed = [7, 28].map(|family| {
            let job = band_job(family, 7);
            let mut witness =
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
            witness.insert(witness.len() - 1, u32::from(b',' - b'!'));
            let counters = replay(&job, &witness, Verdict::Fail);
            (
                counters.check.arithmetic_cells,
                counters.check.scalar_visits,
            )
        });
        assert_eq!(observed, [(21, 21), (21, 6)]);
    }

    #[test]
    fn trailing_separator_refuses_overfilled_check_counters() {
        for (family, arity) in [(7, 21), (28, 6)] {
            let job = band_job(family, 7);
            let limits = WorkLimits::for_family(family);
            let answer = format!("{}0,", "0,".repeat(arity - 1));
            for (mut usage, reason) in [
                (
                    StageUsage {
                        arithmetic_cells: limits.arithmetic_cells.unwrap() + 1,
                        ..StageUsage::default()
                    },
                    "arithmetic scratch limit",
                ),
                (
                    StageUsage {
                        scalar_visits: limits.scalar_visits.unwrap() - arity as u32 + 1,
                        ..StageUsage::default()
                    },
                    "scalar visit limit",
                ),
            ] {
                let (_, attempt) = families::build(&job, &mut BuildUsage::default()).unwrap();
                let before = usage;
                let result = attempt.check_turn(TurnInput::Answer(&answer), &mut usage);
                assert!(matches!(result, Err(Error::InvalidRules(actual)) if actual == reason));
                assert_eq!(usage, before);
            }
        }
    }

    #[test]
    fn ordinary_history_checks_canonical_answers_and_framing() {
        for family in [7, 28] {
            let job = band_job(family, 0);
            let witness =
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
            let answer = Decoder::default()
                .decode_span(&witness[1..witness.len() - 1], 128)
                .unwrap();
            let mut fields = parse_fields(&answer);
            let index = fields.len() - 2;
            fields[index] *= 2;
            fields[index + 1] *= 2;
            let unreduced = fields
                .iter()
                .map(i64::to_string)
                .collect::<Vec<_>>()
                .join(",");
            for invalid in [
                format!("{answer},"),
                format!("{answer},0"),
                format!("{answer} "),
                format!("+{answer}"),
                format!("0{answer}"),
                format!("9223372036854775808,{}", answer.split_once(',').unwrap().1),
                unreduced,
            ] {
                replay(&job, &spell(&invalid, END_OF_TEXT), Verdict::Fail);
            }
            assert_eq!(
                history::replay(
                    &job,
                    &Decoder::default(),
                    &witness[..witness.len() - 1],
                    Verdict::Fail,
                    &mut Counters::default(),
                ),
                Err(Error::InvalidCommitment("truncated generated history"))
            );
            let mut extra = witness.clone();
            extra.push(0);
            assert_eq!(
                history::replay(
                    &job,
                    &Decoder::default(),
                    &extra,
                    Verdict::Pass,
                    &mut Counters::default(),
                ),
                Err(Error::InvalidCommitment("extended generated history"))
            );
            assert_eq!(
                history::replay(
                    &job,
                    &Decoder::default(),
                    &witness,
                    Verdict::Fail,
                    &mut Counters::default(),
                ),
                Err(Error::InvalidCommitment("generated verdict"))
            );

            let mut bad_stop = witness.clone();
            *bad_stop.last_mut().unwrap() = OBSERVATION;
            for malformed in [
                vec![END_OF_TEXT],
                vec![THINK_CLOSE, END_OF_TEXT],
                bad_stop,
                witness[1..].to_vec(),
                [THINK_CLOSE]
                    .into_iter()
                    .chain(witness.iter().copied())
                    .collect(),
                [95].into_iter().chain(witness.iter().copied()).collect(),
                [nacre_text::ASSISTANT]
                    .into_iter()
                    .chain(witness.iter().copied())
                    .collect(),
            ] {
                replay(&job, &malformed, Verdict::Fail);
            }
            let valid_utf8: Vec<_> = [95, 96].into_iter().chain(witness).collect();
            let usage = replay(&job, &valid_utf8, Verdict::Pass);
            assert_eq!(usage.check.decoded_bytes, answer.len() + 2);
        }
    }

    #[test]
    fn bounded_loops_and_phase_counters_reject_one_over() {
        assert_eq!(point_count(6), Some(MAX_POINTS - 1));
        assert_eq!(point_count(7), Some(MAX_POINTS));
        assert_eq!(point_count(8), None);

        for family in [7, 28] {
            let job = band_job(family, 7);
            let limits = WorkLimits::for_family(family);
            let visit_cap = limits.scalar_visits.unwrap();
            let cell_cap = limits.arithmetic_cells.unwrap();

            let witness =
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
            let answer = Decoder::default()
                .decode_span(&witness[1..witness.len() - 1], 502)
                .unwrap();
            let baseline = replay(&job, &witness, Verdict::Pass);
            let build_cost = baseline.build.stage.scalar_visits;
            let check_cost = baseline.check.scalar_visits;

            for delta in [-1, 0, 1] {
                let word_total = limits.words.checked_add_signed(delta).unwrap();
                let mut streams = Streams::new(&job);
                for _ in 0..word_total - baseline.build.draws.words {
                    streams.word(1).unwrap();
                }
                let mut input = InputSink::new(job.resolved().reservations.input);
                let built = build(&job, &mut streams, &mut input, &mut StageUsage::default());
                if delta <= 0 {
                    assert!(built.is_ok());
                    assert_eq!(streams.usage().words, word_total);
                } else {
                    assert!(matches!(
                        built,
                        Err(Error::InvalidRules("generated word limit"))
                    ));
                    assert_eq!(streams.usage().words, limits.words);
                    assert!(input.is_empty());
                }

                let total = visit_cap.checked_add_signed(delta).unwrap();
                let mut usage = StageUsage {
                    scalar_visits: total - build_cost,
                    ..StageUsage::default()
                };
                let mut input = InputSink::new(job.resolved().reservations.input);
                let result = build(&job, &mut Streams::new(&job), &mut input, &mut usage);
                if delta <= 0 {
                    assert!(result.is_ok());
                    assert_eq!(usage.scalar_visits, total);
                } else {
                    assert!(matches!(
                        result,
                        Err(Error::InvalidRules("scalar visit limit"))
                    ));
                    assert!(input.is_empty());
                }

                let (_, attempt) = families::build(&job, &mut BuildUsage::default()).unwrap();
                let mut usage = StageUsage {
                    scalar_visits: total - check_cost,
                    ..StageUsage::default()
                };
                let result = attempt.check_turn(TurnInput::Answer(&answer), &mut usage);
                if delta <= 0 {
                    assert!(matches!(result, Ok(Turn::Pass)));
                    assert_eq!(usage.scalar_visits, total);
                } else {
                    assert!(matches!(
                        result,
                        Err(Error::InvalidRules("scalar visit limit"))
                    ));
                    assert!(usage.scalar_visits <= visit_cap);
                }

                let (_, attempt) = families::build(&job, &mut BuildUsage::default()).unwrap();
                let mut usage = StageUsage {
                    arithmetic_cells: cell_cap.checked_add_signed(delta as isize).unwrap(),
                    ..StageUsage::default()
                };
                let result = attempt.check_turn(TurnInput::Answer(&answer), &mut usage);
                if delta <= 0 {
                    assert!(matches!(result, Ok(Turn::Pass)));
                    assert_eq!(
                        usage.arithmetic_cells,
                        cell_cap.checked_add_signed(delta as isize).unwrap()
                    );
                } else {
                    assert!(matches!(
                        result,
                        Err(Error::InvalidRules("arithmetic scratch limit"))
                    ));
                }
            }

            let (_, attempt) = families::build(&job, &mut BuildUsage::default()).unwrap();
            let mut injected = StageUsage {
                scalar_visits: visit_cap + 1,
                ..StageUsage::default()
            };
            assert!(matches!(
                attempt.check_turn(TurnInput::Answer(&answer), &mut injected),
                Err(Error::InvalidRules("scalar visit limit"))
            ));
        }
    }
}
