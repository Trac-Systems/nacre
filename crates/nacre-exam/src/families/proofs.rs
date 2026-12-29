//! Propositional resolution and word rewriting for generator 1.

use super::{
    Error, InputSink, Job, JobContext, JobSource, Result, StageUsage, Streams, Turn, TurnInput,
    math::record_work, notation,
};

const MAX_P: usize = 10;
const MAX_INPUT_CLAUSES: usize = MAX_P + 1;
const MAX_CLAUSES: usize = MAX_INPUT_CLAUSES + MAX_P;
const MAX_REWRITES: usize = rewrite_limit(MAX_P);

type Clause = [i8; 2];
type Triple = [i64; 3];

pub(super) enum State {
    Logic(Logic),
    Rewriting(Rewriting),
}

pub(super) struct Logic {
    clauses: [Clause; MAX_CLAUSES],
    #[cfg(test)]
    literals: [i8; MAX_P],
    #[cfg(test)]
    order: [u32; MAX_INPUT_CLAUSES],
}

pub(super) struct Rewriting {
    map: [u32; MAX_P],
    source: [u32; MAX_P],
    goal: [u32; MAX_P],
}

const fn rewrite_limit(p: usize) -> usize {
    p * (p + 1) / 2
}

pub(super) fn build<R: JobSource>(
    job: &Job<R>,
    streams: &mut Streams<'_, R>,
    input: &mut InputSink,
    usage: &mut StageUsage,
) -> Result<State, R> {
    let context = job.context();
    let p = 3 + usize::from(context.level());
    if p > MAX_P {
        return Err(Error::InvalidRules("generated proof level"));
    }
    match context.family() {
        8 => {
            record_work(
                &context,
                usage,
                2 * MAX_CLAUSES + 2 * MAX_P + MAX_INPUT_CLAUSES,
                (4 * p + 2) as u32,
            )?;

            let mut variables = [0; MAX_P];
            streams.distinct(0, p as u64, &mut variables[..p])?;
            let mut literals = [0; MAX_P];
            for (literal, variable) in literals[..p].iter_mut().zip(variables) {
                let value = variable as i8 + 1;
                *literal = if streams.u(0, 2)? == 0 { value } else { -value };
            }
            let last = literals[p - 1];
            let terminal = if streams.u(0, 2)? == 0 { last } else { -last };

            let mut order = [0; MAX_INPUT_CLAUSES];
            streams.distinct(0, (p + 1) as u64, &mut order[..=p])?;
            let mut clauses = [[0; 2]; MAX_CLAUSES];
            for (clause, original) in clauses[..=p].iter_mut().zip(order) {
                let j = original as usize;
                *clause = match j {
                    0 => [literals[0], 0],
                    j if j == p => [terminal, 0],
                    j => [-literals[j - 1], literals[j]],
                };
            }

            let fields = clauses[..=p].iter().flatten().copied().map(i64::from);
            notation::prompt(job, fields, input)?;
            Ok(State::Logic(Logic {
                clauses,
                #[cfg(test)]
                literals,
                #[cfg(test)]
                order,
            }))
        }
        9 => {
            record_work(&context, usage, 3 * MAX_P, (4 * p) as u32)?;

            let mut map = [0; MAX_P];
            let mut source = [0; MAX_P];
            let mut goal = [0; MAX_P];
            streams.distinct(0, p as u64, &mut map[..p])?;
            streams.distinct(0, p as u64, &mut source[..p])?;
            streams.distinct(0, p as u64, &mut goal[..p])?;
            for symbol in &mut goal[..p] {
                *symbol += p as u32;
            }

            let fields = [&map[..p], &source[..p], &goal[..p]];
            notation::prompt(
                job,
                fields.into_iter().flatten().copied().map(i64::from),
                input,
            )?;
            Ok(State::Rewriting(Rewriting { map, source, goal }))
        }
        _ => Err(job.refusal()),
    }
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
    if answer.len() > job.reservations().decoded_bytes {
        return Ok(Turn::Fail);
    }
    let p = 3 + usize::from(job.level());
    let passed = match state {
        State::Logic(logic) => logic.check(job, answer, p, usage)?,
        State::Rewriting(rewriting) => rewriting.check(job, answer, p, usage)?,
    };
    Ok(if passed { Turn::Pass } else { Turn::Fail })
}

fn proof_steps<'a, R: JobSource>(
    job: &JobContext<'_, R>,
    answer: &str,
    scratch: &'a mut [Triple],
    limit: usize,
) -> Result<Option<&'a [Triple]>, R> {
    let Some((header, body)) = answer.split_once(',') else {
        return Ok(None);
    };
    let mut count = [0];
    if !notation::integer_list(job, header, &mut count)? {
        return Ok(None);
    }
    let Ok(count) = usize::try_from(count[0]) else {
        return Ok(None);
    };
    if !(1..=limit).contains(&count) {
        return Ok(None);
    }
    let triples = &mut scratch[..count];
    if !notation::integer_list(job, body, triples.as_flattened_mut())? {
        return Ok(None);
    }
    Ok(Some(triples))
}

impl Logic {
    fn check<R: JobSource>(
        mut self,
        job: &JobContext<'_, R>,
        answer: &str,
        p: usize,
        usage: &mut StageUsage,
    ) -> Result<bool, R> {
        let Some((claim, body)) = answer.split_once(',') else {
            return Ok(false);
        };
        match claim {
            "1" => self.check_assignment(job, body, p, usage),
            "0" => {
                let cells = 2 * MAX_CLAUSES + 3 * MAX_P;
                record_work(job, usage, cells, 0)?;
                let mut scratch = [[0; 3]; MAX_P];
                let Some(steps) = proof_steps(job, body, &mut scratch, p)? else {
                    return Ok(false);
                };

                record_work(job, usage, cells, steps.len() as u32)?;
                for (i, &[a, b, pivot]) in steps.iter().enumerate() {
                    let next = p + 1 + i;
                    let (Ok(a), Ok(b)) = (usize::try_from(a), usize::try_from(b)) else {
                        return Ok(false);
                    };
                    if a >= next || b >= next || !(1..=p as i64).contains(&pivot) {
                        return Ok(false);
                    }
                    let pivot = pivot as i8;
                    let (Some(left), Some(right)) = (
                        without_pivot(self.clauses[a], pivot),
                        without_pivot(self.clauses[b], -pivot),
                    ) else {
                        return Ok(false);
                    };
                    if left != 0 && left == -right {
                        return Ok(false);
                    }
                    // Each width-two parent contributes at most one literal.
                    let clause = if left == 0 || left == right {
                        [right, 0]
                    } else {
                        [left, right]
                    };
                    if (clause == [0, 0]) != (i + 1 == steps.len()) {
                        return Ok(false);
                    }
                    self.clauses[next] = clause;
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn check_assignment<R: JobSource>(
        &self,
        job: &JobContext<'_, R>,
        answer: &str,
        p: usize,
        usage: &mut StageUsage,
    ) -> Result<bool, R> {
        record_work(
            job,
            usage,
            2 * MAX_CLAUSES + MAX_P,
            (p + 3 * (p + 1)) as u32,
        )?;
        let mut bits = [0; MAX_P];
        if !notation::integer_list(job, answer, &mut bits[..p])?
            || bits[..p].iter().any(|&bit| bit != 0 && bit != 1)
        {
            return Ok(false);
        }
        Ok(self.clauses[..=p].iter().all(|clause| {
            clause.iter().any(|&literal| {
                literal != 0 && bits[literal.unsigned_abs() as usize - 1] == i64::from(literal > 0)
            })
        }))
    }
}

fn without_pivot([a, b]: Clause, pivot: i8) -> Option<i8> {
    if a == pivot {
        Some(b)
    } else if b == pivot {
        Some(a)
    } else {
        None
    }
}

impl Rewriting {
    fn check<R: JobSource>(
        mut self,
        job: &JobContext<'_, R>,
        answer: &str,
        p: usize,
        usage: &mut StageUsage,
    ) -> Result<bool, R> {
        let cells = 3 * MAX_P + 3 * MAX_REWRITES;
        record_work(job, usage, cells, 0)?;
        let mut scratch = [[0; 3]; MAX_REWRITES];
        let Some(steps) = proof_steps(job, answer, &mut scratch, rewrite_limit(p))? else {
            return Ok(false);
        };

        record_work(job, usage, cells, (steps.len() + p) as u32)?;
        let word = &mut self.source[..p];
        for &[rule, offset, direction] in steps {
            let (Ok(rule), Ok(offset), 0 | 1) =
                (usize::try_from(rule), usize::try_from(offset), direction)
            else {
                return Ok(false);
            };
            if offset >= p {
                return Ok(false);
            }

            if rule == p {
                if offset + 1 == p {
                    return Ok(false);
                }
                // Matching in either direction binds the symbols in order on
                // that side of xy=yx, then exchanges the matched symbols.
                word.swap(offset, offset + 1);
            } else {
                if rule >= p || direction != 0 || word[offset] != rule as u32 {
                    return Ok(false);
                }
                word[offset] = p as u32 + self.map[rule];
            }
        }
        Ok(word == &self.goal[..p])
    }
}

#[cfg(test)]
fn append_fields(text: &mut String, fields: impl IntoIterator<Item = i64>) {
    use std::fmt::Write as _;

    for field in fields {
        write!(text, ",{field}").expect("writing to a String");
    }
}

#[cfg(test)]
fn witness_text(state: State, p: usize) -> String {
    match state {
        State::Logic(logic) => {
            let mut positions = [0; MAX_INPUT_CLAUSES];
            for (shown, &original) in logic.order[..=p].iter().enumerate() {
                positions[original as usize] = shown as i64;
            }

            let literals = &logic.literals[..p];
            if logic.clauses[positions[p] as usize][0] == literals[p - 1] {
                let mut bits = [0; MAX_P];
                for &literal in literals {
                    bits[literal.unsigned_abs() as usize - 1] = i64::from(literal > 0);
                }
                let mut text = String::from("1");
                append_fields(&mut text, bits[..p].iter().copied());
                return text;
            }

            let mut text = format!("0,{p}");
            let mut unit = positions[0];
            for (j, &literal) in literals.iter().enumerate() {
                let other = positions[j + 1];
                let (a, b) = if literal > 0 {
                    (unit, other)
                } else {
                    (other, unit)
                };
                append_fields(&mut text, [a, b, i64::from(literal.abs())]);
                unit = (p + 1 + j) as i64;
            }
            text
        }
        State::Rewriting(mut rewriting) => {
            let mut body = String::new();
            let mut count = p;
            let word = &mut rewriting.source[..p];
            for (offset, symbol) in word.iter_mut().enumerate() {
                append_fields(&mut body, [i64::from(*symbol), offset as i64, 0]);
                *symbol = p as u32 + rewriting.map[*symbol as usize];
            }
            for (offset, goal) in rewriting.goal[..p].iter().enumerate() {
                let mut at = offset
                    + word[offset..]
                        .iter()
                        .position(|symbol| symbol == goal)
                        .expect("translated word is a permutation of the goal");
                while at > offset {
                    at -= 1;
                    word.swap(at, at + 1);
                    append_fields(&mut body, [p as i64, at as i64, 0]);
                    count += 1;
                }
            }
            format!("{count}{body}")
        }
    }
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
    let text = witness_text(state?, 3 + usize::from(job.resolved().level));
    usage.stage.input_ids = input.len();
    super::answer_witness(&text, space, nacre_text::END_OF_TEXT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::families::{
        BuildUsage, Counters, Draw, GENERATED_KIND, InputLimit, Reservations, ResolvedJob,
        SpanDecoder, Verdict, WorkLimits, answer_witness,
        api::test_support::{shadow_jobs, shadow_registry},
        history::{greedy, replay},
        notation::fixture_space,
    };
    use nacre_codec::{Hash, exam::DRAW_ROWS};
    use nacre_text::{END_OF_TEXT, GMASK, SOP, THINK_CLOSE, THINK_OPEN, USER};

    const FACTORS: [usize; 8] = [1, 2, 4, 8, 16, 32, 64, 126];

    fn draw_ranges(family: u64, p: usize) -> Vec<u64> {
        let shuffle = || (1..=p as u64).rev();
        if family == 8 {
            shuffle()
                .chain(std::iter::repeat_n(2, p + 1))
                .chain((1..=p as u64 + 1).rev())
                .collect()
        } else {
            shuffle().chain(shuffle()).chain(shuffle()).collect()
        }
    }

    struct Preset {
        family: u64,
        level: u8,
        picks: Vec<(u64, u32)>,
    }

    impl Preset {
        fn new(family: u64, level: u8, values: &[u32]) -> Self {
            let ranges = draw_ranges(family, 3 + usize::from(level));
            assert_eq!(ranges.len(), values.len());
            Self {
                family,
                level,
                picks: ranges.into_iter().zip(values.iter().copied()).collect(),
            }
        }

        fn job(&self) -> Job<Self> {
            Job::validate(self, DRAW_ROWS as u64, GENERATED_KIND, 0).unwrap()
        }
    }

    impl JobSource for Preset {
        type Key = Vec<(u64, u32)>;
        type Refusal = nacre_rules::outcome::FamilyNotImplemented;

        fn resolve(&self, _: u64) -> Result<ResolvedJob<Self::Key>, Self> {
            let f = FACTORS[usize::from(self.level)];
            Ok(ResolvedJob {
                key: self.picks.clone(),
                seed: [0; 32],
                family: self.family,
                generator: 1,
                level: self.level,
                factor: f as u16,
                ordinal: 0,
                reservations: Reservations {
                    input: InputLimit::AtMost(512 * f),
                    output_ids: 128 * f,
                    decoded_bytes: 8192 * f,
                    build_work: 134_217_728 * f as u128,
                    check_work: 134_217_728 * f as u128,
                },
            })
        }

        fn family_not_implemented(id: u64, generator: u16) -> Self::Refusal {
            Self::Refusal { id, generator }
        }

        fn word(_: &Self::Key, _: u8, _: u32) -> Hash {
            panic!("proof generators use only picks")
        }

        fn pick(
            key: &Self::Key,
            stream: u8,
            index: u32,
            range: u64,
        ) -> std::result::Result<u32, nacre_codec::Error> {
            assert_eq!(stream, 0);
            let (expected, value) = key[index as usize];
            assert_eq!(range, expected);
            Ok(value)
        }
    }

    const LOGIC_A: [u32; 11] = [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    const LOGIC_B: [u32; 11] = [0, 0, 0, 0, 0, 0, 1, 3, 0, 1, 0];
    const LOGIC_C: [u32; 11] = [1, 1, 0, 1, 0, 1, 1, 1, 2, 1, 0];
    const REWRITE_A: [u32; 9] = [0; 9];
    const REWRITE_B: [u32; 9] = [2, 1, 0, 2, 1, 0, 1, 0, 0];
    const REWRITE_C: [u32; 9] = [1, 1, 0, 2, 1, 0, 2, 0, 0];

    struct Graphic;

    impl SpanDecoder for Graphic {
        fn decode_span(&self, ids: &[u32], remaining: usize) -> nacre_text::Result<String> {
            if ids.len() > remaining {
                return Err(nacre_text::Error::Invalid("test decoder byte limit"));
            }
            ids.iter()
                .map(|&id| match id {
                    0..=93 => Ok(char::from(b'!' + id as u8)),
                    id if id == fixture_space().id() => Ok(' '),
                    id => Err(nacre_text::Error::UndecodableId(id)),
                })
                .collect()
        }
    }

    fn assert_answer<R: JobSource>(job: &Job<R>, text: &str, stop: u32, want: Verdict) -> Counters
    where
        R::Refusal: std::fmt::Debug + PartialEq,
    {
        let history = answer_witness::<R::Refusal>(text, fixture_space(), stop).unwrap();
        let mut counters = Counters::default();
        assert_eq!(
            replay(job, &Graphic, &history, want, &mut counters),
            Ok(want)
        );
        assert_eq!(counters.check.turns, 1);
        assert_eq!(counters.check.output_ids, history.len());
        counters
    }

    fn example(family: u64, picks: &[u32], prompt: &str, pass: &str, fail: &str) {
        let job = Preset::new(family, 0, picks).job();
        let (ids, _) = crate::families::build(&job, &mut BuildUsage::default()).unwrap();
        let expected = [GMASK, SOP, USER]
            .into_iter()
            .chain(prompt.bytes().map(|byte| u32::from(byte - b'!')))
            .chain([nacre_text::ASSISTANT, THINK_OPEN])
            .collect::<Vec<_>>();
        assert_eq!(ids, expected);
        assert_answer(&job, pass, END_OF_TEXT, Verdict::Pass);
        assert_answer(&job, fail, USER, Verdict::Fail);
        let history =
            crate::families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
        assert_eq!(
            replay(
                &job,
                &Graphic,
                &history,
                Verdict::Pass,
                &mut Counters::default()
            ),
            Ok(Verdict::Pass)
        );
    }

    #[test]
    fn protocol_work_limits_at_every_band() {
        super::super::integration_tests::assert_protocol_work_limits(&[8, 9]);
    }

    #[test]
    fn logic_worked_examples() {
        example(8, &LOGIC_A, "132,1,0,-1,-2,2,3,3,0", "1,1,0,1", "1,1,1,1");
        example(
            8,
            &LOGIC_B,
            "132,-3,0,-1,2,1,0,-2,3",
            "0,3,2,1,1,4,3,2,5,0,3",
            "0,3,2,1,1,5,3,2,5,0,3",
        );
        example(
            8,
            &LOGIC_C,
            "132,2,3,1,0,-2,0,-3,-1",
            "0,3,0,2,2,4,3,3,1,5,1",
            "0,3,0,2,2,4,3,3,5,1,1",
        );
    }

    #[test]
    fn rewriting_worked_examples() {
        example(
            9,
            &REWRITE_A,
            "140,0,1,2,0,1,2,3,4,5",
            "3,0,0,0,1,1,0,2,2,0",
            "3,0,0,0,1,1,1,2,2,0",
        );
        example(
            9,
            &REWRITE_B,
            "140,2,0,1,2,0,1,4,3,5",
            "4,2,0,0,0,1,0,1,2,0,3,1,1",
            "4,2,0,0,0,1,0,1,2,0,3,2,1",
        );
        example(
            9,
            &REWRITE_C,
            "140,1,2,0,2,0,1,5,4,3",
            "6,2,0,0,0,1,0,1,2,0,3,0,0,3,1,0,3,0,0",
            "6,2,0,0,0,1,0,1,2,0,3,0,0,3,1,0,3,1,0",
        );
    }

    #[test]
    fn each_answer_component_is_checked() {
        for (family, picks, pass) in [
            (8, &LOGIC_A[..], "1,1,0,1"),
            (8, &LOGIC_B[..], "0,3,2,1,1,4,3,2,5,0,3"),
            (9, &REWRITE_C[..], "6,2,0,0,0,1,0,1,2,0,3,0,0,3,1,0,3,0,0"),
        ] {
            let job = Preset::new(family, 0, picks).job();
            let mut fields: Vec<_> = pass.split(',').collect();
            for index in 0..fields.len() {
                let original = fields[index];
                fields[index] = "9223372036854775807";
                assert_answer(&job, &fields.join(","), END_OF_TEXT, Verdict::Fail);
                fields[index] = original;
            }
        }
        let job = Preset::new(8, 0, &LOGIC_A).job();
        for answer in [
            "0", "1,1,-0,1", "1,1,2,1", "1,1,0,1,", "1,1,0,+1", "1,1,0,01", "1,1,0, 1",
        ] {
            assert_answer(&job, answer, END_OF_TEXT, Verdict::Fail);
        }
        for answer in ["0,03,2,1,1", "0,3,2,1,1", "0,3,2,1,1,4,3,2,5,0,3,0"] {
            assert_answer(
                &Preset::new(8, 0, &LOGIC_B).job(),
                answer,
                END_OF_TEXT,
                Verdict::Fail,
            );
        }
        let job = Preset::new(9, 0, &REWRITE_A).job();
        for answer in [
            "03,0,0,0,1,1,0,2,2,0",
            "3,0,0,0,1,1,0,2,2,0,",
            "3,0,0,0,1,1,0,2,2,9223372036854775808",
        ] {
            assert_answer(&job, answer, END_OF_TEXT, Verdict::Fail);
        }
    }

    #[test]
    fn alternative_proofs_and_current_word_matches() {
        let job = Preset::new(8, 0, &LOGIC_B).job();
        // Start by deriving the binary implication from 1 to 3.
        assert_answer(&job, "0,3,1,3,2,2,4,1,5,0,3", USER, Verdict::Pass);

        let job = Preset::new(9, 0, &REWRITE_A).job();
        // Exchange two original symbols, translate at their new offsets,
        // then exchange the translated symbols.
        assert_answer(&job, "5,3,0,1,1,0,0,0,1,0,2,2,0,3,0,0", USER, Verdict::Pass);
        for answer in [
            "5,3,0,1,0,0,0,1,1,0,2,2,0,3,0,0", // stale symbol
            "3,0,3,0,1,1,0,2,2,0",             // ground overrun
            "3,0,0,0,1,1,0,2,2,-1",            // direction below zero
            "4,0,0,0,1,1,0,2,2,0,3,0,2",       // direction above one
            "3,0,0,0,0,0,0,2,2,0",             // ground rule cannot match a translated symbol
        ] {
            assert_answer(&job, answer, END_OF_TEXT, Verdict::Fail);
        }
    }

    #[test]
    fn longest_proofs_and_step_count_boundaries() {
        for family in [8, 9] {
            let mut picks = vec![0; if family == 8 { 32 } else { 30 }];
            if family == 8 {
                picks[20] = 1; // negate the terminal
                picks[21..31].fill(1); // touch all eleven clause slots
            } else {
                // With identity map and source, reverse the goal by swapping
                // its outermost remaining positions.
                for (i, pick) in picks[20..25].iter_mut().enumerate() {
                    *pick = (9 - 2 * i) as u32;
                }
            }
            let job = Preset::new(family, 7, &picks).job();
            let mut usage = BuildUsage::default();
            let ids = crate::families::witness(&job, fixture_space(), &mut usage).unwrap();
            let text = Graphic
                .decode_span(&ids[1..ids.len() - 1], usize::MAX)
                .unwrap();
            let count = if family == 8 { 10 } else { 55 };
            let header = if family == 8 { "0," } else { "" };
            assert!(text.starts_with(&format!("{header}{count},")));
            let measured = assert_answer(&job, &text, END_OF_TEXT, Verdict::Pass);
            assert_eq!(measured.build, usage);
            assert_eq!(usage.draws.swap_entries, if family == 8 { 11 } else { 10 });
            assert_eq!(
                measured.check.scalar_visits,
                if family == 8 { 10 } else { 65 }
            );
            eprintln!("{family} maximum-step case: {:?}", measured);

            let fields: Vec<_> = text
                .strip_prefix(header)
                .unwrap()
                .split(',')
                .skip(1)
                .collect();
            assert_eq!(fields.len(), count * 3);
            // Both prefixes execute every supplied step, but finish before
            // the contradiction or goal is reached.
            let prefix = format!(
                "{header}{},{}",
                count - 1,
                fields[..3 * (count - 1)].join(",")
            );
            let observed = assert_answer(&job, &prefix, END_OF_TEXT, Verdict::Fail);
            assert_eq!(
                observed.check.scalar_visits + 1,
                measured.check.scalar_visits
            );
            let over = format!("{header}{},{},0,0,0", count + 1, fields.join(","));
            assert_eq!(
                assert_answer(&job, &over, END_OF_TEXT, Verdict::Fail)
                    .check
                    .scalar_visits,
                0
            );
            assert_answer(&job, &format!("{header}0"), END_OF_TEXT, Verdict::Fail);
            assert_answer(
                &job,
                &format!("{header}0,0,0,0"),
                END_OF_TEXT,
                Verdict::Fail,
            );

            let mut fields = fields;
            let position = (count - 1) * 3 + usize::from(family == 9);
            fields[position] = if family == 8 { "20" } else { "9" };
            let late_failure = format!("{header}{count},{}", fields.join(","));
            let rejected = assert_answer(&job, &late_failure, END_OF_TEXT, Verdict::Fail);
            assert_eq!(rejected.check.scalar_visits, measured.check.scalar_visits);
        }
    }

    #[test]
    fn level_table_draw_sequences_and_witness_bounds() {
        let registry = shadow_registry();
        for (level, f) in (0..=7).zip(FACTORS) {
            let p = 3 + usize::from(level);
            let source = shadow_jobs(&registry, 2, level);
            for family in [8, 9] {
                let band = source
                    .schedule()
                    .bands()
                    .iter()
                    .find(|band| band.family().id == family && band.level() == level)
                    .unwrap();
                let audit = if family == 8 { 3 * p + 2 } else { 3 * p };
                let mut peak = [0; 8];
                for ordinal in 0..16 {
                    let job = Job::validate(
                        &source,
                        band.first() + u64::from(ordinal),
                        GENERATED_KIND,
                        ordinal,
                    )
                    .unwrap();
                    let limits = job.resolved().reservations;
                    assert_eq!(usize::from(job.resolved().factor), f);
                    assert_eq!(limits.input, InputLimit::AtMost(512 * f));
                    assert_eq!(limits.output_ids, 128 * f);
                    assert_eq!(limits.decoded_bytes, 8192 * f);
                    assert_eq!(limits.build_work, 134_217_728 * f as u128);
                    assert_eq!(limits.check_work, limits.build_work);

                    let mut draws = Vec::new();
                    let mut input = InputSink::new(limits.input);
                    let mut stage = StageUsage::default();
                    let draw_usage = {
                        let mut streams = Streams::new(&job);
                        streams.observe_draws(|draw| draws.push(draw));
                        build(&job, &mut streams, &mut input, &mut stage).unwrap();
                        streams.usage()
                    };
                    assert_eq!(draw_usage.words as usize, audit);
                    assert_eq!(draws.len(), audit);
                    for (index, (draw, range)) in
                        draws.into_iter().zip(draw_ranges(family, p)).enumerate()
                    {
                        assert_eq!(
                            draw,
                            Draw {
                                stream: 0,
                                index: index as u32,
                                range: Some(range),
                            },
                            "family {family}, e={level}, ordinal={ordinal}"
                        );
                    }
                    assert!(draw_usage.swap_entries <= p + usize::from(family == 8));
                    assert!(input.len() <= (128 + 4 * p * p).min(limits.input.ids()));

                    let mut built = BuildUsage::default();
                    let history =
                        crate::families::witness(&job, fixture_space(), &mut built).unwrap();
                    let b8 = (7 + 9 * p).max(5 + 7 * rewrite_limit(p));
                    let common = (30 * p + 20)
                        .max(5 * p * p + 2)
                        .max(7 * rewrite_limit(p) + 5);
                    assert!(history.len() <= b8.min(common).min(limits.output_ids));
                    let mut replayed = Counters::default();
                    assert_eq!(
                        replay(&job, &Graphic, &history, Verdict::Pass, &mut replayed),
                        Ok(Verdict::Pass)
                    );
                    assert_eq!(replayed.build, built);
                    assert_eq!(built.stage.input_ids, input.len());
                    assert_eq!(built.draws, draw_usage);
                    assert_eq!(built.stage.scalar_visits, stage.scalar_visits);
                    assert_eq!(built.stage.arithmetic_cells, stage.arithmetic_cells);
                    assert_eq!(replayed.check.decoded_bytes, history.len() - 2);
                    assert!(replayed.check.decoded_bytes <= limits.decoded_bytes);
                    assert_eq!(replayed.check.output_ids, history.len());

                    let work = WorkLimits::for_family(family);
                    for stage in [built.stage, replayed.check] {
                        assert!(stage.arithmetic_cells <= work.arithmetic_cells.unwrap());
                        assert!(stage.scalar_visits <= work.scalar_visits.unwrap());
                    }
                    for (max, value) in peak.iter_mut().zip([
                        input.len(),
                        history.len(),
                        replayed.check.decoded_bytes,
                        draw_usage.swap_entries,
                        built.stage.arithmetic_cells,
                        built.stage.scalar_visits as usize,
                        replayed.check.arithmetic_cells,
                        replayed.check.scalar_visits as usize,
                    ]) {
                        *max = (*max).max(value);
                    }
                }
                eprintln!(
                    "family {family} level {level} words {audit} peaks [input, output, bytes, swaps, build cells, build visits, check cells, check visits] {peak:?}"
                );
            }
        }
    }

    #[test]
    fn input_output_and_byte_limits_at_every_band() {
        struct ThinkingBytes(usize);

        impl SpanDecoder for ThinkingBytes {
            fn decode_span(&self, ids: &[u32], remaining: usize) -> nacre_text::Result<String> {
                if ids == [0] {
                    if self.0 > remaining {
                        return Err(nacre_text::Error::Invalid("test decoder byte limit"));
                    }
                    Ok(" ".repeat(self.0))
                } else {
                    Graphic.decode_span(ids, remaining)
                }
            }
        }

        let registry = shadow_registry();
        for level in 0..=7 {
            let source = shadow_jobs(&registry, 2, level);
            for family in [8, 9] {
                let band = source
                    .schedule()
                    .bands()
                    .iter()
                    .find(|band| band.family().id == family && band.level() == level)
                    .unwrap();
                let job = Job::validate(&source, band.first(), GENERATED_KIND, 0).unwrap();
                let witness =
                    crate::families::witness(&job, fixture_space(), &mut BuildUsage::default())
                        .unwrap();
                let limits = job.resolved().reservations;
                let input_cap = limits.input.ids();
                let output_cap = limits.output_ids;
                let byte_cap = limits.decoded_bytes;
                let answer_bytes = witness.len() - 2;
                let (frame, _) = crate::families::build(&job, &mut BuildUsage::default()).unwrap();
                for len in frame.len() - 1..=frame.len() + 1 {
                    let result = build(
                        &job,
                        &mut Streams::new(&job),
                        &mut InputSink::new(InputLimit::AtMost(len)),
                        &mut StageUsage::default(),
                    );
                    if len < frame.len() {
                        assert!(matches!(
                            result,
                            Err(Error::InvalidRules("scripted input length"))
                        ));
                    } else {
                        assert!(result.is_ok());
                    }
                }
                for len in input_cap - 1..=input_cap + 1 {
                    let mut sink = InputSink::new(limits.input);
                    let result = sink.extend::<()>(&vec![0; len]);
                    if len <= input_cap {
                        assert_eq!(result, Ok(()));
                        assert_eq!(sink.len(), len);
                    } else {
                        assert_eq!(result, Err(Error::InvalidRules("scripted input length")));
                        assert!(sink.is_empty());
                    }
                }
                for len in output_cap - 1..=output_cap + 1 {
                    let mut scripted = vec![0; len - witness.len()];
                    scripted.extend_from_slice(&witness);
                    let mut ids = scripted.iter().copied();
                    let want = if len <= output_cap {
                        Verdict::Pass
                    } else {
                        Verdict::Fail
                    };
                    let mut counters = Counters::default();
                    let (history, verdict) =
                        greedy(&job, &Graphic, |_| Ok(ids.next().unwrap()), &mut counters).unwrap();
                    assert_eq!(verdict, want);
                    assert_eq!(history, scripted[..len.min(output_cap)]);
                    assert_eq!(ids.next(), (len > output_cap).then_some(END_OF_TEXT));
                    assert_eq!(counters.check.output_ids, len.min(output_cap));
                    let expected_replay = if len <= output_cap {
                        Ok(Verdict::Pass)
                    } else {
                        Err(Error::InvalidCommitment("generated history shape"))
                    };
                    assert_eq!(
                        replay(
                            &job,
                            &Graphic,
                            &scripted,
                            Verdict::Pass,
                            &mut Counters::default()
                        ),
                        expected_replay
                    );
                }
                let mut scripted = vec![0];
                scripted.extend_from_slice(&witness);
                for len in byte_cap - 1..=byte_cap + 1 {
                    let thinking = len - answer_bytes;
                    let want = if len <= byte_cap {
                        Verdict::Pass
                    } else {
                        Verdict::Fail
                    };
                    let mut counters = Counters::default();
                    assert_eq!(
                        replay(
                            &job,
                            &ThinkingBytes(thinking),
                            &scripted,
                            want,
                            &mut counters
                        ),
                        Ok(want)
                    );
                    assert_eq!(
                        counters.check.decoded_bytes,
                        if len <= byte_cap { len } else { thinking }
                    );
                    assert_eq!(counters.check.output_ids, scripted.len());
                }
            }
        }
        eprintln!(
            "maximum band thresholds exercised: input 64512 IDs, output 16128 IDs, decoded 1032192 bytes"
        );
    }

    #[test]
    fn words_and_sparse_entries_respect_the_common_limits() {
        for (family, values) in [(8, &LOGIC_A[..]), (9, &REWRITE_A[..])] {
            let job = Preset::new(family, 0, values).job();
            let limit = WorkLimits::for_family(family).words;
            let ranges = draw_ranges(family, 3);
            for total in limit - 1..=limit + 1 {
                let before = total - ranges.len() as u32;
                let script: Vec<_> = (0..before)
                    .map(|i| (1, i, 1, 0))
                    .chain(
                        ranges
                            .iter()
                            .copied()
                            .enumerate()
                            .map(|(i, range)| (0, i as u32, range, 0)),
                    )
                    .take(limit as usize)
                    .collect();
                let mut streams = Streams::prescribed(&job, &script).unwrap();
                for _ in 0..before {
                    streams.pick(1, 1).unwrap();
                }
                let mut sink = InputSink::new(job.resolved().reservations.input);
                let result = build(&job, &mut streams, &mut sink, &mut StageUsage::default());
                if total <= limit {
                    assert!(result.is_ok());
                    assert_eq!(streams.usage().words, total);
                } else {
                    assert!(matches!(
                        result,
                        Err(Error::InvalidRules("generated word limit"))
                    ));
                    assert!(sink.is_empty());
                    assert!(streams.usage().words <= limit);
                }
            }

            // Chain swaps touch one fresh position per pick after the first.
            // Family shuffles are smaller, so exercise the shared helper here.
            let cap = WorkLimits::for_family(family).swap_entries;
            for entries in cap - 1..=cap + 1 {
                let script: Vec<_> = (0..entries - 1)
                    .map(|j| (0, j as u32, (entries - j) as u64, 1))
                    .collect();
                let mut streams = Streams::prescribed(&job, &script).unwrap();
                let result = streams.distinct(0, entries as u64, &mut vec![0; entries - 1]);
                if entries <= cap {
                    assert_eq!(result, Ok(()));
                    assert_eq!(streams.usage().swap_entries, entries);
                } else {
                    assert_eq!(
                        result,
                        Err(Error::InvalidRules("generated swap entry limit"))
                    );
                    assert_eq!(streams.usage().swap_entries, cap);
                }
            }
        }
    }

    #[test]
    fn arithmetic_cells_and_visits_enforced_in_both_phases() {
        for (family, values, answer) in [
            (8, &LOGIC_B[..], "0,3,2,1,1,4,3,2,5,0,3"),
            (9, &REWRITE_C[..], "6,2,0,0,0,1,0,1,2,0,3,0,0,3,1,0,3,0,0"),
        ] {
            let job = Preset::new(family, 0, values).job();
            let limits = WorkLimits::for_family(family);
            let cells = limits.arithmetic_cells.unwrap();
            let visits = limits.scalar_visits.unwrap();
            let baseline = assert_answer(&job, answer, END_OF_TEXT, Verdict::Pass);
            for total in visits - 1..=visits + 1 {
                let mut build_usage = StageUsage {
                    scalar_visits: total - baseline.build.stage.scalar_visits,
                    ..StageUsage::default()
                };
                let result = build(
                    &job,
                    &mut Streams::new(&job),
                    &mut InputSink::new(job.resolved().reservations.input),
                    &mut build_usage,
                );
                let (_, attempt) =
                    crate::families::build(&job, &mut BuildUsage::default()).unwrap();
                let mut check_usage = StageUsage {
                    scalar_visits: total - baseline.check.scalar_visits,
                    ..StageUsage::default()
                };
                let checked = attempt.check_turn(TurnInput::Answer(answer), &mut check_usage);
                if total <= visits {
                    assert!(result.is_ok());
                    assert!(matches!(checked, Ok(Turn::Pass)));
                    assert_eq!(build_usage.scalar_visits, total);
                    assert_eq!(check_usage.scalar_visits, total);
                } else {
                    assert!(matches!(
                        result,
                        Err(Error::InvalidRules("scalar visit limit"))
                    ));
                    assert!(matches!(
                        checked,
                        Err(Error::InvalidRules("scalar visit limit"))
                    ));
                }
            }
            for total in cells - 1..=cells + 1 {
                let mut build_usage = StageUsage {
                    arithmetic_cells: total,
                    ..StageUsage::default()
                };
                let result = build(
                    &job,
                    &mut Streams::new(&job),
                    &mut InputSink::new(job.resolved().reservations.input),
                    &mut build_usage,
                );
                let (_, attempt) =
                    crate::families::build(&job, &mut BuildUsage::default()).unwrap();
                let mut check_usage = StageUsage {
                    arithmetic_cells: total,
                    ..StageUsage::default()
                };
                let checked = attempt.check_turn(TurnInput::Answer(answer), &mut check_usage);
                if total <= cells {
                    assert!(result.is_ok());
                    assert!(matches!(checked, Ok(Turn::Pass)));
                    assert_eq!(build_usage.arithmetic_cells, total);
                    assert_eq!(check_usage.arithmetic_cells, total);
                } else {
                    assert!(matches!(
                        result,
                        Err(Error::InvalidRules("arithmetic scratch limit"))
                    ));
                    assert!(matches!(
                        checked,
                        Err(Error::InvalidRules("arithmetic scratch limit"))
                    ));
                }
            }
            let (_, attempt) = crate::families::build(&job, &mut BuildUsage::default()).unwrap();
            let mut over = StageUsage {
                scalar_visits: visits + 1,
                ..StageUsage::default()
            };
            assert!(matches!(
                attempt.check_turn(TurnInput::Answer(answer), &mut over),
                Err(Error::InvalidRules("scalar visit limit"))
            ));
        }
    }

    #[test]
    fn replay_distinguishes_invalid_commits_from_failed_attempts() {
        for (family, picks) in [(8, &LOGIC_A[..]), (9, &REWRITE_A[..])] {
            let job = Preset::new(family, 0, picks).job();
            let witness =
                crate::families::witness(&job, fixture_space(), &mut BuildUsage::default())
                    .unwrap();
            let mut alternative_stop = witness.clone();
            *alternative_stop.last_mut().unwrap() = USER;
            assert_eq!(
                replay(
                    &job,
                    &Graphic,
                    &alternative_stop,
                    Verdict::Pass,
                    &mut Counters::default()
                ),
                Ok(Verdict::Pass)
            );
            for history in [
                [END_OF_TEXT].as_slice(),
                &[THINK_CLOSE, THINK_CLOSE, END_OF_TEXT],
            ] {
                assert_eq!(
                    replay(
                        &job,
                        &Graphic,
                        history,
                        Verdict::Fail,
                        &mut Counters::default()
                    ),
                    Ok(Verdict::Fail)
                );
            }
            assert_eq!(
                replay(
                    &job,
                    &Graphic,
                    &witness[..witness.len() - 1],
                    Verdict::Pass,
                    &mut Counters::default()
                ),
                Err(Error::InvalidCommitment("truncated generated history"))
            );
            assert_eq!(
                replay(
                    &job,
                    &Graphic,
                    &witness,
                    Verdict::Fail,
                    &mut Counters::default()
                ),
                Err(Error::InvalidCommitment("generated verdict"))
            );
            let mut longer = witness;
            longer.push(END_OF_TEXT);
            assert_eq!(
                replay(
                    &job,
                    &Graphic,
                    &longer,
                    Verdict::Pass,
                    &mut Counters::default()
                ),
                Err(Error::InvalidCommitment("extended generated history"))
            );
        }
    }
}
