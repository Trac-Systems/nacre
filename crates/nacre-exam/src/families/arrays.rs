//! Acyclic NAND circuits and zero-exterior integer convolution.

use super::{
    DrawUsage, Error, InputSink, Job, JobContext, JobSource, Reservations, Result, Signed,
    StageUsage, Streams, Turn, TurnInput, math, notation,
};

const LOGIC: u64 = 26;
const CONVOLUTION: u64 = 27;
const MAX_ORDER: usize = 10;
const MAX_WIRES: usize = 4 * MAX_ORDER;
const MAX_ANSWERS: usize = MAX_ORDER * MAX_ORDER;
const KERNEL_SIDE: usize = 3;
const KERNEL_CELLS: usize = KERNEL_SIDE * KERNEL_SIDE;
const PROMPT_OVERHEAD: usize = 8;
const DECIMAL_CELLS: usize = 20;
const PARSER_CELLS: usize = 8;
const SOLVER_CELLS: usize = 16;

pub(super) struct State {
    family: u64,
    order: usize,
    factor: u16,
    reservations: Reservations,
    operands: Vec<i64>,
}

struct Layout {
    operands: usize,
    answers: usize,
    input_ids: usize,
}

fn order(level: u8) -> Option<usize> {
    let order = 3 + usize::from(level);
    (order <= MAX_ORDER).then_some(order)
}

fn layout(family: u64, p: usize) -> Option<Layout> {
    match family {
        LOGIC => {
            // Gate j can have two-digit operands starting at j = 11.
            let two_digit_gates = 4 * p - p.max(11);
            Some(Layout {
                operands: 7 * p,
                answers: 3 * p,
                input_ids: PROMPT_OVERHEAD + 14 * p + 2 * two_digit_gates,
            })
        }
        CONVOLUTION => Some(Layout {
            operands: p * p + KERNEL_CELLS,
            answers: p * p,
            input_ids: PROMPT_OVERHEAD + 3 * (p * p + KERNEL_CELLS),
        }),
        _ => None,
    }
}

pub(super) fn build<R: JobSource>(
    job: &Job<R>,
    streams: &mut Streams<'_, R>,
    input: &mut InputSink,
    usage: &mut StageUsage,
) -> Result<State, R> {
    let context = job.context();
    let family = context.family();
    if job.resolved().generator != 1 {
        return Err(context.refusal());
    }
    let p = order(context.level()).ok_or(Error::InvalidRules("grid level"))?;
    let layout = layout(family, p).ok_or_else(|| context.refusal())?;
    let reservations = context.reservations();
    if !input.is_empty() || streams.usage() != DrawUsage::default() {
        return Err(Error::InvalidRules("grid build must start fresh"));
    }
    if reservations.input.ids() < layout.input_ids {
        return Err(Error::InvalidRules("scripted input length"));
    }

    math::record_work(
        &context,
        usage,
        layout.operands + DECIMAL_CELLS,
        layout.operands as u32,
    )?;
    let mut operands = Vec::with_capacity(layout.operands);
    if family == LOGIC {
        for _ in 0..p {
            operands.push(i64::from(streams.u(0, 2)?));
        }
        for wire in p..4 * p {
            operands.push(i64::from(streams.u(0, wire as u64)?));
            operands.push(i64::from(streams.u(0, wire as u64)?));
        }
    } else {
        for _ in 0..p * p {
            operands.push(streams.s(0, 9)?);
        }
        for _ in 0..KERNEL_CELLS {
            operands.push(streams.s(0, 3)?);
        }
    }

    notation::prompt(job, operands.iter().copied(), input)?;
    Ok(State {
        family,
        order: p,
        factor: context.factor(),
        reservations,
        operands,
    })
}

pub(super) fn check_turn<R: JobSource>(
    job: &JobContext<'_, R>,
    state: State,
    input: TurnInput<'_>,
    usage: &mut StageUsage,
) -> Result<Turn<State>, R> {
    let p = state.order;
    if job.family() != state.family
        || order(job.level()) != Some(p)
        || job.factor() != state.factor
        || job.reservations() != state.reservations
    {
        return Err(Error::InvalidRules("grid state context"));
    }
    let layout = layout(state.family, p).ok_or(Error::InvalidRules("grid state family"))?;
    if state.operands.len() != layout.operands {
        return Err(Error::InvalidRules("grid operand count"));
    }
    let TurnInput::Answer(answer) = input else {
        return Ok(Turn::Fail);
    };

    // The common scanner takes a fixed destination and at most one field
    // visit per slot. Reserve its full scan even on a syntax failure.
    math::record_work(
        job,
        usage,
        layout.operands + MAX_ANSWERS + PARSER_CELLS,
        layout.answers as u32,
    )?;
    let mut answer_fields = [0; MAX_ANSWERS];
    let submitted = &mut answer_fields[..layout.answers];
    if !notation::integer_list(job, answer, submitted)? {
        return Ok(Turn::Fail);
    }

    let (scratch, visits) = if state.family == LOGIC {
        (MAX_WIRES, p + 3 * p)
    } else {
        (0, layout.operands + (1 + KERNEL_CELLS) * layout.answers)
    };
    math::record_work(
        job,
        usage,
        layout.operands + 2 * MAX_ANSWERS + SOLVER_CELLS + scratch,
        (visits + layout.answers) as u32,
    )?;
    let mut expected = [0; MAX_ANSWERS];
    let expected = &mut expected[..layout.answers];
    let (first, rest) = state
        .operands
        .split_at(if state.family == LOGIC { p } else { p * p });
    if state.family == LOGIC {
        gate_bits(job, first, rest, expected)?;
    } else {
        convolution(job, p, first, rest, expected)?;
    }

    let mut equal = true;
    for (&submitted, &expected) in submitted.iter().zip(expected.iter()) {
        equal &= submitted == expected;
    }
    Ok(if equal { Turn::Pass } else { Turn::Fail })
}

fn gate_bits<R: JobSource>(
    job: &JobContext<'_, R>,
    inputs: &[i64],
    gates: &[i64],
    expected: &mut [i64],
) -> Result<(), R> {
    let one = Signed::new(false, 1);
    let mut wires = [Signed::new(false, 0); MAX_WIRES];
    for (&bit, wire) in inputs.iter().zip(&mut wires) {
        if !(0..=1).contains(&bit) {
            return Err(Error::InvalidRules("grid input bit"));
        }
        *wire = Signed::new(false, bit as u128);
    }
    let (pairs, _) = gates.as_chunks::<2>();
    for (gate, (&[left, right], field)) in pairs.iter().zip(expected).enumerate() {
        let wire = inputs.len() + gate;
        let left = wire_index::<R>(left, wire)?;
        let right = wire_index::<R>(right, wire)?;
        let product = math::multiply(job, wires[left], wires[right])?;
        let bit = math::add(job, one, Signed::new(true, product.magnitude()))?;
        wires[wire] = bit;
        *field = i64::try_from(bit).map_err(|_| Error::InvalidRules("grid gate bit"))?;
    }
    Ok(())
}

fn wire_index<R: JobSource>(value: i64, current: usize) -> Result<usize, R> {
    usize::try_from(value)
        .ok()
        .filter(|&wire| wire < current)
        .ok_or(Error::InvalidRules("grid wire index"))
}

fn signed(value: i64) -> Signed {
    Signed::new(value < 0, u128::from(value.unsigned_abs()))
}

fn convolution<R: JobSource>(
    job: &JobContext<'_, R>,
    p: usize,
    image: &[i64],
    kernel: &[i64],
    expected: &mut [i64],
) -> Result<(), R> {
    if image
        .iter()
        .any(|value| !(1..=9).contains(&value.unsigned_abs()))
        || kernel
            .iter()
            .any(|value| !(1..=3).contains(&value.unsigned_abs()))
    {
        return Err(Error::InvalidRules("grid coefficient"));
    }

    for (index, field) in expected.iter_mut().enumerate() {
        let (i, j) = (index / p, index % p);
        let mut sum = Signed::new(false, 0);
        for (tap, &coefficient) in kernel.iter().enumerate() {
            let (u, v) = (tap / KERNEL_SIDE, tap % KERNEL_SIDE);
            let pixel = match ((i + 1).checked_sub(u), (j + 1).checked_sub(v)) {
                (Some(row), Some(col)) if row < p && col < p => image[row * p + col],
                _ => 0,
            };
            let product = math::multiply(job, signed(pixel), signed(coefficient))?;
            sum = math::add(job, sum, product)?;
        }
        *field = i64::try_from(sum).map_err(|_| Error::InvalidRules("grid convolution field"))?;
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
    let state = build(job, &mut streams, &mut input, &mut usage.stage);
    usage.draws = streams.usage();
    let state = state?;
    usage.stage.input_ids = input.len();

    let p = state.order;
    let operands = state.operands;
    let context = job.context();
    // The test witness uses Boolean NAND and scatters each pixel into its
    // output neighbors, independently of the checker's input lookup.
    let fields = if state.family == LOGIC {
        math::record_work(
            &context,
            &mut usage.stage,
            operands.len() + 7 * p + SOLVER_CELLS,
            (10 * p) as u32,
        )?;
        let mut wires = Vec::with_capacity(4 * p);
        wires.extend(operands[..p].iter().map(|&bit| bit == 1));
        for &[left, right] in operands[p..].as_chunks::<2>().0 {
            wires.push(!(wires[left as usize] && wires[right as usize]));
        }
        wires[p..]
            .iter()
            .map(|&bit| Signed::new(false, u128::from(bit)))
            .collect()
    } else {
        math::record_work(
            &context,
            &mut usage.stage,
            operands.len() + p * p + SOLVER_CELLS,
            ((2 + KERNEL_CELLS) * p * p) as u32,
        )?;
        let (image, kernel) = operands.split_at(p * p);
        let mut fields = vec![Signed::new(false, 0); p * p];
        for (index, &pixel) in image.iter().enumerate() {
            let (row, col) = (index / p, index % p);
            for (tap, &coefficient) in kernel.iter().enumerate() {
                let target_row = row + tap / KERNEL_SIDE;
                let target_col = col + tap % KERNEL_SIDE;
                if (1..=p).contains(&target_row) && (1..=p).contains(&target_col) {
                    let field = &mut fields[(target_row - 1) * p + target_col - 1];
                    let product = math::multiply(&context, signed(pixel), signed(coefficient))?;
                    *field = math::add(&context, *field, product)?;
                }
            }
        }
        fields
    };
    let answer = fields
        .into_iter()
        .map(|value| {
            i64::try_from(value)
                .map(|field| field.to_string())
                .map_err(|_| Error::InvalidRules("grid witness field"))
        })
        .collect::<Result<Vec<_>, R>>()?
        .join(",");
    super::answer_witness(&answer, space, nacre_text::END_OF_TEXT)
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, fmt::Debug};

    use nacre_rules::{
        ParameterTable,
        outcome::{OutcomeDraw, Plan},
    };
    use nacre_text::{END_OF_TEXT, OBSERVATION, THINK_CLOSE, USER};

    use super::*;
    use crate::families::{
        self, BuildUsage, Counters, Draw, GENERATED_KIND, InputLimit, ResolvedJob, SpanDecoder,
        Verdict, WorkLimits,
        api::test_support::{RuleJobs, base_receipt, shadow_jobs, shadow_registry},
        history,
        notation::fixture_space,
    };

    const FAMILIES: [u64; 2] = [26, 27];
    const FACTORS: [usize; 8] = [1, 2, 4, 8, 16, 32, 64, 126];

    fn band_job(source: &RuleJobs, family: u64, level: u8) -> Result<Job<RuleJobs>, RuleJobs> {
        let band = source
            .schedule()
            .bands()
            .iter()
            .find(|band| band.family().id == family && band.level() == level)
            .unwrap();
        Job::validate(source, band.first(), GENERATED_KIND, 0)
    }

    fn seeded_job(family: u64, level: u8) -> Job<RuleJobs> {
        band_job(&shadow_jobs(&shadow_registry(), 2, level), family, level).unwrap()
    }

    fn populations(family: u64, p: usize) -> impl Iterator<Item = u64> {
        let (prefix, prefix_range, suffix, suffix_range) = if family == 26 {
            (p, 2, 6 * p, 0)
        } else {
            (p * p, 18, 9, 6)
        };
        std::iter::repeat_n(prefix_range, prefix).chain((0..suffix).map(move |index| {
            if family == 26 {
                (p + index / 2) as u64
            } else {
                suffix_range
            }
        }))
    }

    struct Scripted {
        template: Job<RuleJobs>,
        picks: Vec<(u64, u32)>,
        input: InputLimit,
    }

    impl JobSource for Scripted {
        type Key = Vec<(u64, u32)>;
        type Refusal = <RuleJobs as JobSource>::Refusal;

        fn resolve(&self, position: u64) -> Result<ResolvedJob<Self::Key>, Self> {
            assert_eq!(position, self.template.position());
            let metadata = self.template.resolved();
            Ok(ResolvedJob {
                key: self.picks.clone(),
                seed: metadata.seed,
                family: metadata.family,
                generator: metadata.generator,
                level: metadata.level,
                factor: metadata.factor,
                ordinal: metadata.ordinal,
                reservations: Reservations {
                    input: self.input,
                    ..metadata.reservations
                },
            })
        }

        fn family_not_implemented(family: u64, generator: u16) -> Self::Refusal {
            RuleJobs::family_not_implemented(family, generator)
        }

        fn word(_: &Self::Key, _: u8, _: u32) -> nacre_codec::Hash {
            panic!("grid families draw only picks")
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

    fn scripted_job(family: u64, level: u8, fields: &[i64], limit: Option<usize>) -> Job<Scripted> {
        let template = seeded_job(family, level);
        let input = limit.map_or(template.resolved().reservations.input, InputLimit::AtMost);
        let ranges: Vec<_> = populations(family, 3 + usize::from(level)).collect();
        assert_eq!(fields.len(), ranges.len());
        let picks = ranges
            .into_iter()
            .zip(fields.iter().copied())
            .map(|(range, value)| {
                let offset = if family == 26 {
                    value
                } else {
                    value + range as i64 / 2 - i64::from(value > 0)
                };
                let offset = u32::try_from(offset).unwrap();
                assert!(u64::from(offset) < range);
                (range, offset)
            })
            .collect();
        let position = template.position();
        Job::validate(
            &Scripted {
                template,
                picks,
                input,
            },
            position,
            GENERATED_KIND,
            0,
        )
        .unwrap()
    }

    #[derive(Default)]
    struct Decoder {
        thinking_bytes: usize,
    }

    impl SpanDecoder for Decoder {
        fn decode_span(&self, ids: &[u32], remaining: usize) -> nacre_text::Result<String> {
            if let [94, padding @ ..] = ids
                && padding.iter().all(|&id| id == 0)
            {
                let bytes = self.thinking_bytes + padding.len();
                if bytes > remaining {
                    return Err(nacre_text::Error::Invalid("fixture byte limit"));
                }
                return Ok(" ".repeat(bytes));
            }
            if ids.len() > remaining {
                return Err(nacre_text::Error::Invalid("fixture byte limit"));
            }
            let bytes = ids
                .iter()
                .map(|&id| match id {
                    0..=93 => Ok(b'!' + id as u8),
                    95 => Ok(0xc3),
                    _ => Err(nacre_text::Error::UndecodableId(id)),
                })
                .collect::<nacre_text::Result<Vec<_>>>()?;
            String::from_utf8(bytes).map_err(|error| nacre_text::Error::Utf8(error.utf8_error()))
        }
    }

    fn spell(text: &str, stop: u32) -> Vec<u32> {
        families::answer_witness::<()>(text, fixture_space(), stop).unwrap()
    }

    fn parse_fields(text: &str) -> Vec<i64> {
        text.split(',')
            .map(|value| value.parse().unwrap())
            .collect()
    }

    fn text(fields: &[i64]) -> String {
        fields
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(",")
    }

    fn fields(ids: &[u32]) -> Vec<i64> {
        parse_fields(&answer_text(ids))
    }

    fn answer_text(ids: &[u32]) -> String {
        Decoder::default()
            .decode_span(&ids[1..ids.len() - 1], ids.len())
            .unwrap()
    }

    fn replay<R: JobSource>(job: &Job<R>, ids: &[u32], verdict: Verdict) -> Counters
    where
        R::Refusal: Debug + PartialEq,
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
            let operands = parse_fields(input);
            let job = scripted_job(family, 0, &operands[1..], None);
            let (frame, _) = families::build(&job, &mut BuildUsage::default()).unwrap();
            let expected: Vec<_> = [154822, 154824, 154827]
                .into_iter()
                .chain(input.bytes().map(|b| u32::from(b - b'!')))
                .chain([154828, 154841])
                .collect();
            assert_eq!(frame, expected, "{input}");

            let pass = spell(pass, END_OF_TEXT);
            let fail = spell(fail, END_OF_TEXT);
            let witness =
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
            assert_eq!(witness, pass);
            replay(&job, &pass, Verdict::Pass);
            replay(&job, &fail, Verdict::Fail);
        }
    }

    #[test]
    fn protocol_work_limits_at_every_band() {
        super::super::integration_tests::assert_protocol_work_limits(&[26, 27]);
    }

    #[test]
    fn digital_logic_worked_examples() {
        worked_examples(
            26,
            [
                (
                    "276,1,0,1,0,2,1,1,3,4,4,5,6,6,2,7,8,0,9,5,10,10",
                    "0,1,1,0,1,0,1,0,1",
                    "0,1,0,0,1,0,1,0,1",
                ),
                (
                    "276,0,0,0,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10",
                    "1,0,1,0,1,0,1,0,1",
                    "1,0,1,0,1,0,1,0,0",
                ),
                (
                    "276,1,1,1,0,1,0,1,0,1,0,1,0,1,0,1,0,1,0,1,0,1",
                    "0,0,0,0,0,0,0,0,0",
                    "1,0,0,0,0,0,0,0,0",
                ),
            ],
        );
    }

    #[test]
    fn convolution_worked_examples() {
        worked_examples(
            27,
            [
                (
                    "284,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1",
                    "4,6,4,6,9,6,4,6,4",
                    "9,6,4,6,9,6,4,6,4",
                ),
                (
                    "284,1,2,3,4,5,6,7,8,9,2,1,1,1,1,1,1,1,1",
                    "17,27,16,35,54,33,24,39,28",
                    "12,27,16,35,54,33,24,39,28",
                ),
                (
                    "284,-9,-9,-9,-9,-9,-9,-9,-9,-9,3,3,3,3,3,3,3,3,3",
                    "-108,-162,-108,-162,-243,-162,-108,-162,-108",
                    "-108,-162,-108,-162,-242,-162,-108,-162,-108",
                ),
            ],
        );
    }

    fn mutate_every_field<R: JobSource>(job: &Job<R>, expected: &[i64], mutate: impl Fn(i64) -> i64)
    where
        R::Refusal: Debug + PartialEq,
    {
        let witness = families::witness(job, fixture_space(), &mut BuildUsage::default()).unwrap();
        assert_eq!(fields(&witness), expected);
        let passed = replay(job, &witness, Verdict::Pass);
        let mut submitted = expected.to_vec();
        for (index, &value) in expected.iter().enumerate() {
            submitted[index] = mutate(value);
            let failed = replay(job, &spell(&text(&submitted), END_OF_TEXT), Verdict::Fail);
            assert_eq!(
                failed.check.scalar_visits, passed.check.scalar_visits,
                "field {index}"
            );
            assert_eq!(
                failed.check.arithmetic_cells, passed.check.arithmetic_cells,
                "field {index}"
            );
            submitted[index] = value;
        }

        // Even a last-component failure at the largest size can consume both
        // full allowances before evaluation.
        submitted[expected.len() - 1] = mutate(expected[expected.len() - 1]);
        let answer = spell(&text(&submitted), END_OF_TEXT);
        let reservations = job.resolved().reservations;
        let mut ids = vec![0; reservations.output_ids - answer.len()];
        ids[0] = 94;
        ids.extend(answer.iter());
        let decoder = Decoder {
            thinking_bytes: reservations.decoded_bytes - (ids.len() - 1 - 2),
        };
        let mut counters = Counters::default();
        assert_eq!(
            history::replay(job, &decoder, &ids, Verdict::Fail, &mut counters),
            Ok(Verdict::Fail)
        );
        assert_eq!(counters.check.output_ids, reservations.output_ids);
        assert_eq!(counters.check.decoded_bytes, reservations.decoded_bytes);
        assert_eq!(counters.check.scalar_visits, passed.check.scalar_visits);
        assert_eq!(
            counters.check.arithmetic_cells,
            passed.check.arithmetic_cells
        );
    }

    #[test]
    fn largest_circuit_checks_every_gate_and_both_wire_indices() {
        let mut operands = vec![1; 10];
        operands[0] = 0;
        for gate in 10..40 {
            operands.extend(if gate == 38 { [0, 37] } else { [gate - 1; 2] });
        }
        let job = scripted_job(26, 7, &operands, None);
        let mut expected: Vec<_> = (0..30).map(|i| i % 2).collect();
        expected[28..].copy_from_slice(&[1, 0]);
        mutate_every_field(&job, &expected, |bit| 1 - bit);

        // These are malformed states rather than model answers. Test both
        // source slots at the first and last gates, including an out-of-array
        // index that would panic if dereferenced before validation.
        for (gate, slot) in [(0, 10), (29, 68)] {
            let wire = 10 + gate;
            for index in [slot, slot + 1] {
                for invalid in [-1, wire, wire + 1, i64::MAX] {
                    let mut input = InputSink::new(job.resolved().reservations.input);
                    let mut state = build(
                        &job,
                        &mut Streams::new(&job),
                        &mut input,
                        &mut StageUsage::default(),
                    )
                    .unwrap();
                    state.operands[index] = invalid;
                    assert!(matches!(
                        check_turn(
                            &job.context(),
                            state,
                            TurnInput::Answer(&text(&expected)),
                            &mut StageUsage::default()
                        ),
                        Err(Error::InvalidRules("grid wire index"))
                    ));
                }
            }
        }
    }

    #[test]
    fn largest_convolution_checks_every_position_and_both_extrema() {
        for pixel in [-9, 9] {
            let mut operands = vec![pixel; 100];
            operands.extend([3; 9]);
            let job = scripted_job(27, 7, &operands, None);
            let widths = [2, 3, 3, 3, 3, 3, 3, 3, 3, 2];
            let expected: Vec<_> = widths
                .iter()
                .flat_map(|&height| widths.map(move |width| height * width * pixel * 3))
                .collect();
            assert_eq!(expected[11].abs(), 243);
            assert_eq!(text(&expected).len() + 2, if pixel < 0 { 501 } else { 401 });
            mutate_every_field(&job, &expected, |value| value - value.signum());
        }
    }

    #[test]
    fn corner_impulse_follows_asymmetric_kernel_without_wrapping() {
        let mut operands = vec![1; 100];
        operands.extend([-3, -2, -1, 1, 2, 3, -1, 1, -2]);
        let base = scripted_job(27, 7, &operands, None);
        let baseline =
            families::witness(&base, fixture_space(), &mut BuildUsage::default()).unwrap();
        let mut expected = fields(&baseline);
        for (index, increment) in [(0, 16), (1, 24), (10, 8), (11, -16)] {
            expected[index] += increment;
        }
        operands[0] = 9;
        let impulse = scripted_job(27, 7, &operands, None);
        replay(&base, &baseline, Verdict::Pass);
        replay(
            &impulse,
            &spell(&text(&expected), END_OF_TEXT),
            Verdict::Pass,
        );
        replay(&impulse, &baseline, Verdict::Fail);
        assert_eq!(
            history::replay(
                &impulse,
                &Decoder::default(),
                &baseline,
                Verdict::Pass,
                &mut Counters::default()
            ),
            Err(Error::InvalidCommitment("generated verdict"))
        );
    }

    #[test]
    fn seeded_draw_order_and_constructive_witness_fit_every_band() {
        for family in FAMILIES {
            for (level, factor) in (0..=7).zip(FACTORS) {
                let job = seeded_job(family, level);
                let limits = job.resolved().reservations;
                let p = 3 + usize::from(level);
                let draws = RefCell::new(Vec::new());
                let (frame, draw_usage, stage) = {
                    let mut streams = Streams::new(&job);
                    streams.observe_draws(|draw| draws.borrow_mut().push(draw));
                    let mut input = InputSink::new(limits.input);
                    let mut stage = StageUsage::default();
                    build(&job, &mut streams, &mut input, &mut stage).unwrap();
                    (input.into_ids::<()>().unwrap(), streams.usage(), stage)
                };
                let expected: Vec<_> = populations(family, p)
                    .enumerate()
                    .map(|(index, n)| Draw {
                        stream: 0,
                        index: index as u32,
                        range: Some(n),
                    })
                    .collect();
                assert_eq!(
                    draws.into_inner(),
                    expected,
                    "family {family} level {level}"
                );
                let words = if family == 26 { 7 * p } else { p * p + 9 };
                assert_eq!(draw_usage.words as usize, words);
                assert_eq!(draw_usage.swap_entries, 0);

                let mut construction = BuildUsage::default();
                let ids = families::witness(&job, fixture_space(), &mut construction).unwrap();
                let observed = replay(&job, &ids, Verdict::Pass);
                assert_eq!(observed.build.draws, draw_usage);
                assert_eq!(construction.draws, draw_usage);
                assert_eq!(observed.build.stage.input_ids, frame.len());
                assert_eq!(observed.check.input_ids, frame.len());
                assert_eq!(construction.stage.input_ids, frame.len());

                let (
                    input_bound,
                    output_bound,
                    check_cells,
                    check_visits,
                    witness_cells,
                    witness_visits,
                ) = if family == 26 {
                    (
                        8 + 14 * p + 2 * (4 * p - 11),
                        6 * p + 1,
                        7 * p + 256,
                        10 * p,
                        (7 * p + 20).max(14 * p + 16),
                        17 * p,
                    )
                } else {
                    (
                        8 + 3 * words,
                        5 * p * p + 1,
                        words + 216,
                        words + 12 * p * p,
                        (words + 20).max(words + p * p + 16),
                        words + 11 * p * p,
                    )
                };
                let b24 = (30 * p + 12).max(8 * (2 * p + 1) + 2).max(5 * p * p + 2);
                let common = (30 * p + 20)
                    .max(5 * p * p + 2)
                    .max(7 * p * (p + 1) / 2 + 5);
                assert_eq!(limits.input, InputLimit::AtMost(512 * factor));
                assert_eq!(limits.output_ids, 128 * factor);
                assert_eq!(limits.decoded_bytes, 8192 * factor);
                assert_eq!(limits.build_work, 134_217_728 * factor as u128);
                assert_eq!(limits.check_work, limits.build_work);
                assert!(frame.len() <= input_bound.min(128 + 4 * p * p).min(limits.input.ids()));
                assert!(ids.len() <= output_bound.min(b24).min(common).min(limits.output_ids));
                assert_eq!(fields(&ids).len(), if family == 26 { 3 * p } else { p * p });
                assert_eq!(observed.check.decoded_bytes, ids.len() - 2);
                assert!(observed.check.decoded_bytes <= limits.decoded_bytes);
                assert_eq!(observed.check.turns, 1);
                assert_eq!(stage.arithmetic_cells, words + 20);
                assert_eq!(stage.scalar_visits as usize, words);
                assert_eq!(observed.check.arithmetic_cells, check_cells);
                assert_eq!(observed.check.scalar_visits as usize, check_visits);
                assert_eq!(construction.stage.arithmetic_cells, witness_cells);
                assert_eq!(construction.stage.scalar_visits as usize, witness_visits);
                eprintln!(
                    "ID {family} e={level}: frame {}/{input_bound}, witness {}/{output_bound}, bytes {}, words {words}, swaps 0, cells/visits build {}/{}, witness {}/{}, check {}/{}",
                    frame.len(),
                    ids.len(),
                    observed.check.decoded_bytes,
                    stage.arithmetic_cells,
                    stage.scalar_visits,
                    construction.stage.arithmetic_cells,
                    construction.stage.scalar_visits,
                    observed.check.arithmetic_cells,
                    observed.check.scalar_visits
                );
            }
        }
    }

    #[test]
    fn input_limits_and_fresh_stream_preflight_at_every_band() {
        for family in FAMILIES {
            for (level, factor) in (0..=7).zip(FACTORS) {
                let p = 3 + usize::from(level);
                let operands: Vec<_> = if family == 26 {
                    std::iter::repeat_n(1, p)
                        .chain((p..4 * p).flat_map(|gate| [gate as i64 - 1; 2]))
                        .collect()
                } else {
                    std::iter::repeat_n(-9, p * p).chain([-3; 9]).collect()
                };
                let job = scripted_job(family, level, &operands, None);
                let (frame, _) = families::build(&job, &mut BuildUsage::default()).unwrap();
                assert_eq!(
                    frame.len(),
                    8 + if family == 26 {
                        14 * p + 2 * (4 * p - 11)
                    } else {
                        3 * (p * p + 9)
                    }
                );

                for cap in frame.len() - 1..=frame.len() + 1 {
                    let edge = scripted_job(family, level, &operands, Some(cap));
                    let mut usage = BuildUsage::default();
                    let result = families::build(&edge, &mut usage);
                    if cap < frame.len() {
                        assert!(matches!(
                            result,
                            Err(Error::InvalidRules("scripted input length"))
                        ));
                        assert_eq!(usage, BuildUsage::default());
                    } else {
                        assert_eq!(result.unwrap().0, frame);
                        assert_eq!(usage.draws.words as usize, operands.len());
                    }

                    let mut sink = InputSink::new(InputLimit::AtMost(cap));
                    let result = build(
                        &job,
                        &mut Streams::new(&job),
                        &mut sink,
                        &mut StageUsage::default(),
                    );
                    if cap < frame.len() {
                        assert!(matches!(
                            result,
                            Err(Error::InvalidRules("scripted input length"))
                        ));
                        assert!(sink.is_empty());
                    } else {
                        assert!(result.is_ok());
                        assert_eq!(sink.into_ids::<()>().unwrap(), frame);
                    }
                }

                let cap = 512 * factor;
                assert_eq!(job.resolved().reservations.input, InputLimit::AtMost(cap));
                for len in cap - 1..=cap + 1 {
                    let mut sink = InputSink::new(job.resolved().reservations.input);
                    let result = sink.extend::<()>(&vec![0; len]);
                    if len <= cap {
                        assert_eq!(result, Ok(()));
                        assert_eq!(sink.into_ids::<()>().unwrap().len(), len);
                    } else {
                        assert_eq!(result, Err(Error::InvalidRules("scripted input length")));
                        assert!(sink.is_empty());
                    }
                }

                let mut streams = Streams::new(&job);
                let mut sink = InputSink::new(job.resolved().reservations.input);
                build(&job, &mut streams, &mut sink, &mut StageUsage::default()).unwrap();
                let mut empty = InputSink::new(job.resolved().reservations.input);
                let mut usage = StageUsage::default();
                assert!(matches!(
                    build(&job, &mut streams, &mut empty, &mut usage),
                    Err(Error::InvalidRules("grid build must start fresh"))
                ));
                assert_eq!(streams.usage().words as usize, operands.len());
                assert!(empty.is_empty());
                assert_eq!(usage, StageUsage::default());
            }
        }
    }

    #[test]
    fn output_and_decoded_byte_limits_at_every_band() {
        for family in FAMILIES {
            for (level, factor) in (0..=7).zip(FACTORS) {
                let job = seeded_job(family, level);
                let witness =
                    families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
                let output_cap = 128 * factor;
                let byte_cap = 8192 * factor;
                for len in output_cap - 1..=output_cap + 1 {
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
                    if len <= output_cap {
                        assert_eq!(verdict, Verdict::Pass);
                        assert_eq!(script.next(), None);
                        replay(&job, &ids, Verdict::Pass);
                    } else {
                        assert_eq!(verdict, Verdict::Fail);
                        assert_eq!(script.next(), Some(END_OF_TEXT));
                        replay(&job, &observed, Verdict::Fail);
                        assert_eq!(
                            history::replay(
                                &job,
                                &Decoder::default(),
                                &ids,
                                Verdict::Pass,
                                &mut Counters::default()
                            ),
                            Err(Error::InvalidCommitment("generated history shape"))
                        );
                    }
                }

                for len in byte_cap - 1..=byte_cap + 1 {
                    let decoder = Decoder {
                        thinking_bytes: len - (witness.len() - 2),
                    };
                    let ids: Vec<_> = [94].into_iter().chain(witness.iter().copied()).collect();
                    let verdict = if len <= byte_cap {
                        Verdict::Pass
                    } else {
                        Verdict::Fail
                    };
                    let mut usage = Counters::default();
                    assert_eq!(
                        history::replay(&job, &decoder, &ids, verdict, &mut usage),
                        Ok(verdict)
                    );
                    assert_eq!(usage.check.output_ids, ids.len());
                    assert_eq!(
                        usage.check.decoded_bytes,
                        if len <= byte_cap {
                            len
                        } else {
                            decoder.thinking_bytes
                        }
                    );
                }
            }
        }
    }

    #[test]
    fn authenticated_work_grants_preflight_at_every_band() {
        let registry = shadow_registry();
        let base = base_receipt([7; 32]);
        let parameters = ParameterTable::active();
        for (level, factor) in (0..=7).zip(FACTORS) {
            let plan = Plan::new(&registry, 2, vec![level; registry.families().len()]).unwrap();
            let draw = OutcomeDraw {
                base: base.clone(),
                plan: plan.clone(),
            };
            let required = 134_217_728 * factor as u128;
            for amount in required - 1..=required + 1 {
                for reserved in [[amount, required], [required, amount]] {
                    let source =
                        RuleJobs::new(&registry, &draw, &base, &plan, &parameters, reserved)
                            .unwrap();
                    for family in FAMILIES {
                        let job = band_job(&source, family, level);
                        if amount < required {
                            assert!(matches!(
                                job,
                                Err(Error::InvalidRules("outcome work reservation"))
                            ));
                        } else {
                            let mut usage = BuildUsage::default();
                            families::build(&job.unwrap(), &mut usage).unwrap();
                            assert!(usage.draws.words > 0);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn word_swap_cell_and_visit_limits_at_every_band() {
        for family in FAMILIES {
            for level in 0..=7 {
                let job = seeded_job(family, level);
                let limits = WorkLimits::for_family(family);
                assert_eq!(
                    (
                        limits.words,
                        limits.swap_entries,
                        limits.arithmetic_cells,
                        limits.scalar_visits
                    ),
                    (256, 256, Some(65_536), Some(1_048_576))
                );

                // Neither recipe shuffles. Exercise the same job's shared
                // draw and sparse-swap limits separately from its fresh build.
                let mut stream = Streams::new(&job);
                for count in 1..=257 {
                    let result = stream.pick(0, 1);
                    assert_eq!(stream.usage().words, count.min(256));
                    if count <= 256 {
                        assert_eq!(result, Ok(0));
                    } else {
                        assert_eq!(result, Err(Error::InvalidRules("generated word limit")));
                    }
                }
                for entries in 255usize..=257 {
                    let count = entries.div_ceil(2);
                    let shared = entries % 2;
                    let script: Vec<_> = (0..count)
                        .map(|index| {
                            let partner = count + index.saturating_sub(shared);
                            (
                                0,
                                index as u32,
                                (2 * count - index) as u64,
                                (partner - index) as u32,
                            )
                        })
                        .collect();
                    let mut stream = Streams::prescribed(&job, &script).unwrap();
                    let mut swaps = vec![u32::MAX; count];
                    let result = stream.distinct(0, (2 * count) as u64, &mut swaps);
                    if entries <= 256 {
                        assert_eq!(result, Ok(()));
                        assert_eq!(stream.usage().swap_entries, entries);
                    } else {
                        assert_eq!(
                            result,
                            Err(Error::InvalidRules("generated swap entry limit"))
                        );
                        assert_eq!(stream.usage().swap_entries, 255);
                        assert_eq!(swaps.last(), Some(&u32::MAX));
                    }
                }

                let witness =
                    families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
                let answer = answer_text(&witness);
                let baseline = replay(&job, &witness, Verdict::Pass);
                let run = |check, mut stage| {
                    if check {
                        let (_, attempt) =
                            families::build(&job, &mut BuildUsage::default()).unwrap();
                        let result = attempt
                            .check_turn(TurnInput::Answer(&answer), &mut stage)
                            .map(|turn| assert!(matches!(turn, Turn::Pass)));
                        (result, stage)
                    } else {
                        let mut usage = BuildUsage {
                            stage,
                            ..BuildUsage::default()
                        };
                        let result = families::build(&job, &mut usage).map(|_| ());
                        if result.is_err() {
                            assert_eq!(usage.draws, DrawUsage::default());
                        }
                        (result, usage.stage)
                    }
                };

                for (check, measured) in [(false, baseline.build.stage), (true, baseline.check)] {
                    for total in 65_535..=65_537 {
                        let (result, stage) = run(
                            check,
                            StageUsage {
                                arithmetic_cells: total,
                                ..StageUsage::default()
                            },
                        );
                        assert_eq!(stage.arithmetic_cells, total);
                        if total <= 65_536 {
                            assert_eq!(result, Ok(()));
                        } else {
                            assert_eq!(
                                result,
                                Err(Error::InvalidRules("arithmetic scratch limit"))
                            );
                            assert_eq!(stage.scalar_visits, 0);
                        }
                    }
                    for total in 1_048_575..=1_048_577 {
                        let (result, stage) = run(
                            check,
                            StageUsage {
                                scalar_visits: total - measured.scalar_visits,
                                ..StageUsage::default()
                            },
                        );
                        if total <= 1_048_576 {
                            assert_eq!(result, Ok(()));
                            assert_eq!(stage.scalar_visits, total);
                        } else {
                            assert_eq!(result, Err(Error::InvalidRules("scalar visit limit")));
                            assert!(stage.scalar_visits <= 1_048_576);
                        }
                    }
                    let (result, _) = run(
                        check,
                        StageUsage {
                            scalar_visits: 1_048_577,
                            ..StageUsage::default()
                        },
                    );
                    assert_eq!(result, Err(Error::InvalidRules("scalar visit limit")));
                }
            }
        }
    }

    #[test]
    fn malformed_answers_and_history_boundaries() {
        for family in FAMILIES {
            let job = seeded_job(family, 7);
            let witness =
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
            let answer = answer_text(&witness);
            replay(&job, &spell(&answer, USER), Verdict::Pass);
            let (first, rest) = answer.split_once(',').unwrap();
            for malformed in [
                format!("+{answer}"),
                format!("0{answer}"),
                format!("-0,{rest}"),
                format!("9223372036854775808,{rest}"),
                format!("-9223372036854775809,{rest}"),
                format!(" {answer}"),
                format!("{first},,{rest}"),
                first.to_owned(),
                format!("{answer},0"),
            ] {
                replay(&job, &spell(&malformed, END_OF_TEXT), Verdict::Fail);
            }
            for malformed in [
                vec![END_OF_TEXT],
                vec![THINK_CLOSE, END_OF_TEXT],
                witness[1..].to_vec(),
                [vec![THINK_CLOSE], witness.clone()].concat(),
                [vec![95], witness.clone()].concat(),
                [vec![nacre_text::ASSISTANT], witness.clone()].concat(),
                [witness[..witness.len() - 1].to_vec(), vec![OBSERVATION]].concat(),
            ] {
                replay(&job, &malformed, Verdict::Fail);
            }
            for (ids, error) in [
                (&witness[..witness.len() - 1], "truncated generated history"),
                (
                    &[witness.clone(), vec![0]].concat()[..],
                    "extended generated history",
                ),
            ] {
                assert_eq!(
                    history::replay(
                        &job,
                        &Decoder::default(),
                        ids,
                        Verdict::Pass,
                        &mut Counters::default()
                    ),
                    Err(Error::InvalidCommitment(error))
                );
            }
        }
    }

    #[test]
    fn trailing_separator_charges_parser_scratch_and_visits() {
        for family in FAMILIES {
            for level in 0..=7 {
                let job = seeded_job(family, level);
                let p = 3 + usize::from(level);
                let (operands, arity) = if family == 26 {
                    (7 * p, 3 * p)
                } else {
                    (p * p + 9, p * p)
                };
                let witness =
                    families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
                let mut malformed = answer_text(&witness);
                malformed.push(',');
                let counters = replay(&job, &spell(&malformed, END_OF_TEXT), Verdict::Fail);
                assert_eq!(counters.check.arithmetic_cells, operands + 108);
                assert_eq!(counters.check.scalar_visits, arity as u32);

                for (mut usage, error) in [
                    (
                        StageUsage {
                            scalar_visits: 1_048_577 - arity as u32,
                            ..StageUsage::default()
                        },
                        "scalar visit limit",
                    ),
                    (
                        StageUsage {
                            arithmetic_cells: 65_537,
                            ..StageUsage::default()
                        },
                        "arithmetic scratch limit",
                    ),
                ] {
                    let before = usage;
                    let (_, attempt) = families::build(&job, &mut BuildUsage::default()).unwrap();
                    assert!(matches!(
                        attempt.check_turn(TurnInput::Answer(&malformed), &mut usage),
                        Err(Error::InvalidRules(reason)) if reason == error
                    ));
                    assert_eq!(usage, before);
                }
            }
        }
    }

    #[test]
    fn state_shape_context_and_coefficient_limits() {
        assert_eq!(order(6), Some(9));
        assert_eq!(order(7), Some(10));
        assert_eq!(order(8), None);
        for family in FAMILIES {
            let job = seeded_job(family, 7);
            let other = seeded_job(family, 6);
            let build_state = || {
                let mut sink = InputSink::new(job.resolved().reservations.input);
                build(
                    &job,
                    &mut Streams::new(&job),
                    &mut sink,
                    &mut StageUsage::default(),
                )
                .unwrap()
            };
            let witness =
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
            let answer = answer_text(&witness);
            let input = || TurnInput::Answer(&answer);
            assert!(matches!(
                check_turn(
                    &other.context(),
                    build_state(),
                    input(),
                    &mut StageUsage::default()
                ),
                Err(Error::InvalidRules("grid state context"))
            ));
            for delta in [-1, 0, 1] {
                let mut state = build_state();
                let length = state.operands.len().checked_add_signed(delta).unwrap();
                state.operands.resize(length, 1);
                let result = check_turn(&job.context(), state, input(), &mut StageUsage::default());
                if delta == 0 {
                    assert!(matches!(result, Ok(Turn::Pass)));
                } else {
                    assert!(matches!(
                        result,
                        Err(Error::InvalidRules("grid operand count"))
                    ));
                }
            }
            let bad_values: &[(usize, i64, &str)] = if family == 26 {
                &[(0, -1, "grid input bit"), (0, 2, "grid input bit")]
            } else {
                &[
                    (99, 0, "grid coefficient"),
                    (99, 10, "grid coefficient"),
                    (0, -10, "grid coefficient"),
                    (108, 0, "grid coefficient"),
                    (108, 4, "grid coefficient"),
                    (100, -4, "grid coefficient"),
                ]
            };
            for &(index, value, reason) in bad_values {
                let mut state = build_state();
                state.operands[index] = value;
                assert!(matches!(
                    check_turn(&job.context(), state, input(), &mut StageUsage::default()),
                    Err(Error::InvalidRules(message)) if message == reason
                ));
            }
        }
    }
}
