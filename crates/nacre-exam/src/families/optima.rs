//! Generated paths and flows, matching and scheduling.

use super::{
    Error, InputSink, Job, JobContext, JobSource, Result, Signed, StageUsage, Streams, Turn,
    TurnInput, math, notation,
};

const PATHS_AND_FLOWS: u64 = 10;
const MATCHING_AND_SCHEDULING: u64 = 11;
const MAX_LEVEL: u8 = 7;
const OPERAND_RANGE: u64 = 99;
const PROMPT_OVERHEAD: usize = 8;
// In addition to the operand and optimum tables, reserve the two answer
// fields, two result cells and the scalar operands and accumulators.
const CHECK_SCALAR_CELLS: usize = 12;

pub(super) struct State {
    family: u64,
    p: usize,
    fields: Vec<u64>,
}

pub(super) fn build<R: JobSource>(
    job: &Job<R>,
    streams: &mut Streams<'_, R>,
    input: &mut InputSink,
    usage: &mut StageUsage,
) -> Result<State, R> {
    let context = job.context();
    let family = context.family();
    if job.resolved().generator != 1 || !matches!(family, PATHS_AND_FLOWS | MATCHING_AND_SCHEDULING)
    {
        return Err(job.refusal());
    }
    if context.level() > MAX_LEVEL {
        return Err(Error::InvalidRules("optima level"));
    }
    if !input.is_empty() || streams.usage() != super::DrawUsage::default() {
        return Err(Error::InvalidRules("optima build must start fresh"));
    }

    let p = 3 + usize::from(context.level());
    // Both recipes have p(p+1) operands. The graph interleaves length and
    // capacity per edge. The matching matrix is row-major, then the job times.
    let count = p * (p + 1);
    if context.reservations().input.ids() < PROMPT_OVERHEAD + 3 * count {
        return Err(Error::InvalidRules("scripted input length"));
    }
    math::record_work(&context, usage, count + 1, count as u32)?;
    let mut fields = Vec::with_capacity(count);
    for _ in 0..count {
        fields.push(streams.p(0, OPERAND_RANGE)?);
    }
    notation::prompt(job, fields.iter().map(|&field| field as i64), input)?;
    Ok(State { family, p, fields })
}

pub(super) fn check_turn<R: JobSource>(
    job: &JobContext<'_, R>,
    state: State,
    input: TurnInput<'_>,
    usage: &mut StageUsage,
) -> Result<Turn<State>, R> {
    // The dispatcher carries state with its originating JobContext. Also
    // verify the recipe dimensions before using any part of the state.
    if job.family() != state.family || 3 + usize::from(job.level()) != state.p {
        return Err(Error::InvalidRules("optima state context"));
    }
    let TurnInput::Answer(answer) = input else {
        return Ok(Turn::Fail);
    };
    let p = state.p;
    let (table_cells, visits) = if state.family == PATHS_AND_FLOWS {
        let edges = p * (p + 1) / 2;
        let cuts = 1 << (p - 1);
        // Charge every edge of every cut, including edges whose tail is out.
        (p + 1, p + edges + cuts * (1 + p + edges))
    } else {
        let subsets = 1 << p;
        // Each column appears in exactly half the sets. Scheduling computes
        // one sum and evaluates one partition per nonempty set.
        (subsets, 2 * (subsets - 1) + p * (subsets / 2) + p)
    };
    math::record_work(
        job,
        usage,
        state.fields.len() + table_cells + CHECK_SCALAR_CELLS,
        (visits + 2) as u32,
    )?;

    let mut fields = [0; 2];
    if !notation::integer_list(job, answer, &mut fields)? {
        return Ok(Turn::Fail);
    }
    let optima = if state.family == PATHS_AND_FLOWS {
        paths_and_flows::<R>(p, &state.fields)?
    } else {
        matching_and_scheduling::<R>(p, &state.fields)?
    };
    for (field, optimum) in fields.into_iter().zip(optima) {
        let expected = i64::try_from(Signed::new(false, optimum))
            .map_err(|_| Error::InvalidRules("optima answer field"))?;
        if field != expected {
            return Ok(Turn::Fail);
        }
    }
    Ok(Turn::Pass)
}

// The first i rows of lexicographic edges contain p + (p-1) + ... + (p-i+1) pairs.
fn edge_offset(p: usize, i: usize, j: usize) -> usize {
    i * (2 * p + 1 - i) + 2 * (j - i - 1)
}

fn paths_and_flows<R: JobSource>(p: usize, edges: &[u64]) -> Result<[u128; 2], R> {
    let mut distance = vec![0; p + 1];
    for j in 1..=p {
        let mut best = u128::MAX;
        for (i, &prefix) in distance[..j].iter().enumerate() {
            let length = edges[edge_offset(p, i, j)];
            let candidate = add::<R>(prefix, u128::from(length))?;
            best = best.min(candidate);
        }
        distance[j] = best;
    }

    let mut min_cut = u128::MAX;
    for interior in 0..(1 << (p - 1)) {
        // Shift the internal subset up one bit, force the source in, and
        // leave the sink out.
        let cut = (interior << 1) | 1;
        let mut capacity = 0;
        for i in 0..p {
            for j in i + 1..=p {
                if cut & (1 << i) != 0 && cut & (1 << j) == 0 {
                    let edge_capacity = edges[edge_offset(p, i, j) + 1];
                    capacity = add::<R>(capacity, u128::from(edge_capacity))?;
                }
            }
        }
        min_cut = min_cut.min(capacity);
    }
    Ok([distance[p], min_cut])
}

fn matching_and_scheduling<R: JobSource>(p: usize, fields: &[u64]) -> Result<[u128; 2], R> {
    let (costs, jobs) = fields.split_at(p * p);
    let subsets = 1 << p;
    let mut table = vec![0; subsets];
    for set in 1..subsets {
        let row = set.count_ones() as usize - 1;
        let mut columns = set;
        let mut best = u128::MAX;
        while columns != 0 {
            let column = columns.trailing_zeros() as usize;
            let prefix = table[set ^ (1 << column)];
            let candidate = add::<R>(prefix, u128::from(costs[row * p + column]))?;
            best = best.min(candidate);
            columns &= columns - 1;
        }
        table[set] = best;
    }
    let matching_cost = table[subsets - 1];

    let mut total = 0;
    for &duration in jobs {
        total = add::<R>(total, u128::from(duration))?;
    }
    // The empty set leaves all jobs on the second machine. In ascending set
    // order, each sum overwrites the matching cell before the sum is used.
    let mut makespan = total;
    for set in 1..subsets {
        let job = set.trailing_zeros() as usize;
        let first = add::<R>(table[set ^ (1 << job)], u128::from(jobs[job]))?;
        table[set] = first;
        let second = total
            .checked_sub(first)
            .ok_or(Error::InvalidRules("optima subset sum"))?;
        makespan = makespan.min(first.max(second));
    }
    Ok([matching_cost, makespan])
}

// Every operand is nonnegative, so widening to u128 preserves its sign.
fn add<R: JobSource>(left: u128, right: u128) -> Result<u128, R> {
    left.checked_add(right)
        .ok_or(Error::InvalidRules("optima addition overflow"))
}

#[cfg(test)]
fn witness_values(state: &State) -> [u64; 2] {
    use std::collections::VecDeque;

    fn shortest(length: &[Vec<u64>], source: usize, sink: usize) -> u64 {
        if source == sink {
            return 0;
        }
        (source + 1..=sink)
            .map(|next| length[source][next] + shortest(length, next, sink))
            .min()
            .unwrap()
    }

    fn max_flow(mut residual: Vec<Vec<u64>>, sink: usize) -> u64 {
        let mut flow = 0;
        loop {
            let mut parent = vec![None; sink + 1];
            parent[0] = Some(0);
            let mut queue = VecDeque::from([0]);
            while let Some(from) = queue.pop_front() {
                for (to, prev) in parent.iter_mut().enumerate() {
                    if residual[from][to] != 0 && prev.is_none() {
                        *prev = Some(from);
                        queue.push_back(to);
                    }
                }
            }
            if parent[sink].is_none() {
                return flow;
            }
            let mut bottleneck = u64::MAX;
            let mut to = sink;
            while to != 0 {
                let from = parent[to].unwrap();
                bottleneck = bottleneck.min(residual[from][to]);
                to = from;
            }
            to = sink;
            while to != 0 {
                let from = parent[to].unwrap();
                residual[from][to] -= bottleneck;
                residual[to][from] += bottleneck;
                to = from;
            }
            flow += bottleneck;
        }
    }

    fn match_rows(costs: &[u64], used: &mut [bool], spent: u64, best: &mut u64) {
        if costs.is_empty() {
            *best = (*best).min(spent);
            return;
        }
        let (row, rest) = costs.split_at(used.len());
        let lower_bound: u64 = costs
            .chunks_exact(used.len())
            .map(|r| r.iter().min().unwrap())
            .sum();
        if spent + lower_bound >= *best {
            return;
        }
        for (column, &cost) in row.iter().enumerate() {
            if !used[column] {
                used[column] = true;
                match_rows(rest, used, spent + cost, best);
                used[column] = false;
            }
        }
    }

    fn assign_jobs(jobs: &[u64], first: u64, second: u64) -> u64 {
        match jobs.split_first() {
            Some((&time, rest)) => {
                assign_jobs(rest, first + time, second).min(assign_jobs(rest, first, second + time))
            }
            None => first.max(second),
        }
    }

    let p = state.p;
    if state.family == PATHS_AND_FLOWS {
        let mut length = vec![vec![0; p + 1]; p + 1];
        let mut capacity = length.clone();
        let mut edges = state.fields.as_chunks::<2>().0.iter();
        for i in 0..p {
            for j in i + 1..=p {
                let edge = edges.next().unwrap();
                length[i][j] = edge[0];
                capacity[i][j] = edge[1];
            }
        }
        [shortest(&length, 0, p), max_flow(capacity, p)]
    } else {
        let (costs, jobs) = state.fields.split_at(p * p);
        let mut best = (0..p).map(|i| costs[i * p + i]).sum();
        match_rows(costs, &mut vec![false; p], 0, &mut best);
        [best, assign_jobs(jobs, 0, 0)]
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
    let [first, second] = witness_values(&state?);
    usage.stage.input_ids = input.len();
    super::answer_witness(&format!("{first},{second}"), space, nacre_text::END_OF_TEXT)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use nacre_codec::Hash;
    use nacre_rules::{
        ParameterTable,
        outcome::{OutcomeDraw, Plan},
    };
    use nacre_text::{END_OF_TEXT, OBSERVATION, THINK_CLOSE, THINK_OPEN, USER};

    use super::*;
    use crate::families::{
        self, BuildUsage, Counters, Draw, GENERATED_KIND, InputLimit, ResolvedJob, SpanDecoder,
        Verdict, WorkLimits,
        api::test_support::{RuleJobs, base_receipt, shadow_jobs, shadow_registry},
        history,
        notation::fixture_space,
    };

    const FACTORS: [usize; 8] = [1, 2, 4, 8, 16, 32, 64, 126];
    const FAMILIES: [u64; 2] = [PATHS_AND_FLOWS, MATCHING_AND_SCHEDULING];
    const LONG_SPACE: u32 = 94;
    const VISIT_LIMIT: u32 = 1 << 20;
    const CELL_LIMIT: usize = 1 << 16;

    const WORKED: [(u64, &str, &str, &str); 6] = [
        (10, "148,1,1,1,1,1,1,1,1,1,1,1,1", "1,3", "1,2"),
        (10, "148,1,5,9,2,10,1,2,2,8,1,3,4", "6,6", "9,6"),
        (10, "148,5,2,2,7,9,3,1,5,1,9,4,1", "6,6", "6,12"),
        (11, "156,1,9,9,9,1,9,9,9,1,2,3,5", "3,5", "3,6"),
        (11, "156,2,2,2,2,2,2,2,2,2,4,4,4", "6,8", "6,6"),
        (11, "156,1,2,9,1,9,9,9,1,2,8,1,2", "5,8", "4,8"),
    ];

    // Supply prescribed operands through the job adapter so tests also run
    // the public build, replay and Greedy entry points with those operands.
    struct Prescribed<'a> {
        source: &'a RuleJobs,
        fields: &'a [u64],
        level: u8,
        input: Option<usize>,
    }

    impl<'a> JobSource for Prescribed<'a> {
        type Key = &'a [u64];
        type Refusal = <RuleJobs as JobSource>::Refusal;

        fn resolve(&self, position: u64) -> Result<ResolvedJob<Self::Key>, Self> {
            let base = self.source.resolve(position)?;
            let mut reservations = base.reservations;
            if let Some(input) = self.input {
                reservations.input = InputLimit::AtMost(input);
            }
            Ok(ResolvedJob {
                key: self.fields,
                seed: base.seed,
                family: base.family,
                generator: base.generator,
                level: self.level,
                factor: base.factor,
                ordinal: base.ordinal,
                reservations,
            })
        }

        fn family_not_implemented(family: u64, generator: u16) -> Self::Refusal {
            RuleJobs::family_not_implemented(family, generator)
        }

        fn word(_: &Self::Key, _: u8, _: u32) -> Hash {
            panic!("the recipe calls only P(99)");
        }

        fn pick(
            key: &Self::Key,
            stream: u8,
            index: u32,
            n: u64,
        ) -> std::result::Result<u32, nacre_codec::Error> {
            assert_eq!((stream, n), (0, 99));
            Ok(u32::try_from(key[index as usize] - 1).unwrap())
        }
    }

    struct GraphicDecoder(usize);

    impl SpanDecoder for GraphicDecoder {
        fn decode_span(&self, ids: &[u32], remaining: usize) -> nacre_text::Result<String> {
            let mut bytes = 0usize;
            for &id in ids {
                bytes += match id {
                    0..=93 => 1,
                    LONG_SPACE => self.0,
                    _ => return Err(nacre_text::Error::Invalid("fixture ID")),
                };
                if bytes > remaining {
                    return Err(nacre_text::Error::Invalid("decoded byte budget"));
                }
            }
            let mut decoded = String::with_capacity(bytes);
            for &id in ids {
                if id == LONG_SPACE {
                    decoded.extend(std::iter::repeat_n(' ', self.0));
                } else {
                    decoded.push(char::from(b'!' + id as u8));
                }
            }
            Ok(decoded)
        }
    }

    fn first_position(source: &RuleJobs, family: u64, level: u8) -> u64 {
        source
            .schedule()
            .bands()
            .iter()
            .find(|band| band.family().id == family && band.level() == level)
            .unwrap()
            .first()
    }

    fn replay<R: JobSource>(job: &Job<R>, answer: &str, stop: u32, claimed: Verdict) -> Counters
    where
        R::Refusal: std::fmt::Debug + PartialEq,
    {
        let ids = families::answer_witness::<R::Refusal>(answer, fixture_space(), stop).unwrap();
        let mut counters = Counters::default();
        assert_eq!(
            history::replay(job, &GraphicDecoder(1), &ids, claimed, &mut counters),
            Ok(claimed)
        );
        counters
    }

    #[test]
    fn protocol_work_limits_at_every_band() {
        super::super::integration_tests::assert_protocol_work_limits(&[10, 11]);
    }

    #[test]
    fn worked_prompts_answers_and_single_field_mutations() {
        let source = shadow_jobs(&shadow_registry(), 1, 0);
        for (family, prompt, answer, near_miss) in WORKED {
            let fields: Vec<u64> = prompt
                .split(',')
                .skip(1)
                .map(|s| s.parse().unwrap())
                .collect();
            let prescribed = Prescribed {
                source: &source,
                fields: &fields,
                level: 0,
                input: None,
            };
            let job = Job::validate(
                &prescribed,
                first_position(&source, family, 0),
                GENERATED_KIND,
                0,
            )
            .unwrap();
            let (ids, _) = families::build(&job, &mut BuildUsage::default()).unwrap();
            let expected: Vec<_> = [154822, 154824, 154827]
                .into_iter()
                .chain(prompt.bytes().map(|byte| u32::from(byte - 33)))
                .chain([154828, 154841])
                .collect();
            assert_eq!(ids, expected);
            let constructed =
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
            assert_eq!(
                constructed,
                families::answer_witness::<()>(answer, fixture_space(), END_OF_TEXT).unwrap()
            );
            replay(&job, answer, END_OF_TEXT, Verdict::Pass);
            replay(&job, answer, USER, Verdict::Pass);
            replay(&job, near_miss, END_OF_TEXT, Verdict::Fail);
            let (first, second) = answer.split_once(',').unwrap();
            for wrong in [format!("0,{second}"), format!("{first},0")] {
                replay(&job, &wrong, END_OF_TEXT, Verdict::Fail);
            }
        }
    }

    fn check_usage(family: u64, p: usize) -> (usize, u32) {
        // Independent counts of the loop bodies, including charged visits
        // for masks and outer rows, and visits reserved for answer fields.
        let (cells, visits) = if family == 10 {
            let edges = (1..=p).sum::<usize>();
            let cuts = 2usize.pow((p - 1) as u32);
            (p + 1, p + edges + cuts + cuts * p + cuts * edges)
        } else {
            let subsets = 2usize.pow(p as u32);
            let candidates: usize = (1..subsets).map(|set| set.count_ones() as usize).sum();
            (subsets, p + 2 * subsets - 2 + candidates)
        };
        (p * p + p + cells + 12, (visits + 2) as u32)
    }

    #[test]
    fn every_band_draw_order_and_constructive_witness_bounds() {
        for (level, factor) in (0..=7).zip(FACTORS) {
            let source = shadow_jobs(&shadow_registry(), 2, level);
            let p = 3 + usize::from(level);
            let words = u32::try_from(p * (p + 1)).unwrap();
            let expected_draws: Vec<_> = (0..words)
                .map(|index| Draw {
                    stream: 0,
                    index,
                    range: Some(99),
                })
                .collect();
            for family in FAMILIES {
                let position = first_position(&source, family, level);
                let job = Job::validate(&source, position, GENERATED_KIND, 0).unwrap();
                let reservations = job.resolved().reservations;
                assert_eq!(job.context().factor() as usize, factor);
                assert_eq!(reservations.input, InputLimit::AtMost(512 * factor));
                assert_eq!(reservations.output_ids, 128 * factor);
                assert_eq!(reservations.decoded_bytes, 8192 * factor);
                assert_eq!(reservations.build_work, 134_217_728 * factor as u128);
                assert_eq!(reservations.check_work, reservations.build_work);

                let observed = RefCell::new(Vec::new());
                let mut streams = Streams::new(&job);
                streams.observe_draws(|draw| observed.borrow_mut().push(draw));
                let mut input = InputSink::new(reservations.input);
                let mut stage = StageUsage::default();
                build(&job, &mut streams, &mut input, &mut stage).unwrap();
                assert_eq!(*observed.borrow(), expected_draws);
                assert_eq!(streams.usage().words, words);
                assert_eq!(streams.usage().swap_entries, 0);
                assert!(words <= WorkLimits::for_family(family).words);
                assert_eq!(stage.scalar_visits, words);
                assert_eq!(stage.arithmetic_cells, words as usize + 1);

                let input_ids = input.len();
                let max_fields = vec![99; words as usize];
                let forced = Prescribed {
                    source: &source,
                    fields: &max_fields,
                    level,
                    input: None,
                };
                let max_job = Job::validate(&forced, position, GENERATED_KIND, 0).unwrap();
                let mut witness_work = BuildUsage::default();
                let max_witness =
                    families::witness(&max_job, fixture_space(), &mut witness_work).unwrap();
                let max_input_ids = witness_work.stage.input_ids;
                assert_eq!(witness_work.draws, streams.usage());
                assert_eq!(max_input_ids, 8 + 3 * words as usize);
                assert!(input_ids <= max_input_ids);
                assert!(max_input_ids <= (128 + 4 * p * p).min(reservations.input.ids()));
                let b10 = 12.max(13 * p + 2);
                let common = (30 * p + 20)
                    .max(5 * p * p + 2)
                    .max(7 * p * (p + 1) / 2 + 5);
                let (cells, visits) = check_usage(family, p);
                assert!(cells <= CELL_LIMIT && visits <= VISIT_LIMIT);

                let seeded_witness =
                    families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
                let mut seeded_counters = Counters::default();
                let mut max_counters = Counters::default();
                assert_eq!(
                    history::replay(
                        &job,
                        &GraphicDecoder(1),
                        &seeded_witness,
                        Verdict::Pass,
                        &mut seeded_counters
                    ),
                    Ok(Verdict::Pass)
                );
                assert_eq!(
                    history::replay(
                        &max_job,
                        &GraphicDecoder(1),
                        &max_witness,
                        Verdict::Pass,
                        &mut max_counters
                    ),
                    Ok(Verdict::Pass)
                );
                for (witness, counters) in [
                    (&seeded_witness, seeded_counters),
                    (&max_witness, max_counters),
                ] {
                    assert!(witness.len() <= b10.min(common).min(reservations.output_ids));
                    assert_eq!(counters.check.arithmetic_cells, cells);
                    assert_eq!(counters.check.scalar_visits, visits);
                    assert_eq!(counters.check.decoded_bytes, witness.len() - 2);
                    assert!(counters.check.decoded_bytes <= reservations.decoded_bytes);
                }
                eprintln!(
                    "family={family} level={level} words={words} swap=0 input_seeded={input_ids} input_max={max_input_ids} output_seeded={} output_max={} bytes_max={} build_cells={} build_visits={} check_cells={cells} check_visits={visits}",
                    seeded_witness.len(),
                    max_witness.len(),
                    max_counters.check.decoded_bytes,
                    stage.arithmetic_cells,
                    stage.scalar_visits
                );
            }
        }
    }

    #[test]
    fn maximum_order_and_last_component_failure() {
        let level = 7;
        let source = shadow_jobs(&shadow_registry(), 2, level);
        for (family, fields, correct, wrong_first, wrong_last) in [
            (10, vec![99; 110], "99,990", "98,990", "99,989"),
            (
                10,
                {
                    let mut fields = vec![1; 110];
                    // The direct 0->10 edge ties with every two-edge path.
                    fields[18] = 2;
                    fields
                },
                "2,10",
                "3,10",
                "2,9",
            ),
            (11, vec![99; 110], "990,495", "989,495", "990,494"),
            (
                11,
                {
                    let mut fields = vec![1; 110];
                    fields[109] = 99;
                    fields
                },
                "10,99",
                "9,99",
                "10,100",
            ),
        ] {
            let prescribed = Prescribed {
                source: &source,
                fields: &fields,
                level,
                input: None,
            };
            let job = Job::validate(
                &prescribed,
                first_position(&source, family, level),
                GENERATED_KIND,
                0,
            )
            .unwrap();
            let passed = replay(&job, correct, USER, Verdict::Pass);
            for wrong in [wrong_first, wrong_last] {
                let failed = replay(&job, wrong, END_OF_TEXT, Verdict::Fail);
                assert_eq!(failed.check.scalar_visits, passed.check.scalar_visits);
                assert_eq!(failed.check.arithmetic_cells, passed.check.arithmetic_cells);
            }
        }
    }

    #[test]
    fn every_band_output_and_decoded_byte_neighbors() {
        for (level, factor) in (0..=7).zip(FACTORS) {
            let source = shadow_jobs(&shadow_registry(), 2, level);
            for family in FAMILIES {
                let position = first_position(&source, family, level);
                let job = Job::validate(&source, position, GENERATED_KIND, 0).unwrap();
                let witness =
                    families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
                let output_cap = factor * 128;
                let byte_cap = factor * 8192;
                for len in output_cap - 1..=output_cap + 1 {
                    let mut padded = vec![0; len - witness.len()];
                    padded.extend(&witness);
                    let expected = if len <= output_cap {
                        Verdict::Pass
                    } else {
                        Verdict::Fail
                    };
                    let mut next = padded.iter().copied();
                    let mut counters = Counters::default();
                    assert_eq!(
                        history::greedy(
                            &job,
                            &GraphicDecoder(1),
                            |_| Ok(next.next().unwrap()),
                            &mut counters
                        ),
                        Ok((padded[..len.min(output_cap)].to_vec(), expected))
                    );
                    assert_eq!(counters.check.output_ids, len.min(output_cap));
                    assert_eq!(next.next(), (len > output_cap).then_some(END_OF_TEXT));
                    let replayed = history::replay(
                        &job,
                        &GraphicDecoder(1),
                        &padded,
                        expected,
                        &mut Counters::default(),
                    );
                    assert_eq!(
                        replayed,
                        if len <= output_cap {
                            Ok(Verdict::Pass)
                        } else {
                            Err(Error::InvalidCommitment("generated history shape"))
                        }
                    );
                }

                let answer_bytes = witness.len() - 2;
                let mut padded = vec![LONG_SPACE];
                padded.extend(&witness);
                for bytes in byte_cap - 1..=byte_cap + 1 {
                    let expected = if bytes <= byte_cap {
                        Verdict::Pass
                    } else {
                        Verdict::Fail
                    };
                    let mut counters = Counters::default();
                    assert_eq!(
                        history::replay(
                            &job,
                            &GraphicDecoder(bytes - answer_bytes),
                            &padded,
                            expected,
                            &mut counters
                        ),
                        Ok(expected)
                    );
                    let observed = if bytes <= byte_cap {
                        bytes
                    } else {
                        bytes - answer_bytes
                    };
                    assert_eq!(counters.check.decoded_bytes, observed);
                    assert_eq!(counters.check.output_ids, padded.len());
                }
            }
        }
    }

    #[test]
    fn every_band_input_and_work_reservation_neighbors() {
        let registry = shadow_registry();
        let base = base_receipt([7; 32]);
        let parameters = ParameterTable::active();
        for (level, factor) in (0..=7).zip(FACTORS) {
            let plan = Plan::new(&registry, 2, vec![level; registry.families().len()]).unwrap();
            let draw = OutcomeDraw {
                base: base.clone(),
                plan: plan.clone(),
            };
            let source = shadow_jobs(&registry, 2, level);
            let p = 3 + usize::from(level);
            let fields = vec![99; p * (p + 1)];
            let full_length = 8 + 3 * fields.len();
            let input_cap = factor * 512;
            let required = 134_217_728 * factor as u128;
            for family in FAMILIES {
                let position = first_position(&source, family, level);
                for len in input_cap - 1..=input_cap + 1 {
                    let mut input = InputSink::new(InputLimit::AtMost(input_cap));
                    let result = input.extend::<()>(&vec![0; len]);
                    if len <= input_cap {
                        assert_eq!(result, Ok(()));
                        assert_eq!(input.len(), len);
                    } else {
                        assert_eq!(result, Err(Error::InvalidRules("scripted input length")));
                        assert!(input.is_empty());
                    }
                }
                for available in full_length - 1..=full_length + 1 {
                    let prescribed = Prescribed {
                        source: &source,
                        fields: &fields,
                        level,
                        input: Some(available),
                    };
                    let job = Job::validate(&prescribed, position, GENERATED_KIND, 0).unwrap();
                    let mut usage = BuildUsage::default();
                    let built = families::build(&job, &mut usage);
                    if available >= full_length {
                        assert_eq!(built.unwrap().0.len(), full_length);
                    } else {
                        assert!(matches!(
                            built,
                            Err(Error::InvalidRules("scripted input length"))
                        ));
                        assert_eq!(usage, BuildUsage::default());
                    }
                }
                for available in required - 1..=required + 1 {
                    for granted in [[available, required], [required, available]] {
                        let source =
                            RuleJobs::new(&registry, &draw, &base, &plan, &parameters, granted)
                                .unwrap();
                        let result = Job::validate(&source, position, GENERATED_KIND, 0);
                        if available >= required {
                            let job = result.unwrap();
                            assert_eq!(job.context().reservations().build_work, required);
                            assert_eq!(job.context().reservations().check_work, required);
                            families::build(&job, &mut BuildUsage::default()).unwrap();
                        } else {
                            assert!(matches!(
                                result,
                                Err(Error::InvalidRules("outcome work reservation"))
                            ));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn every_band_loop_and_scratch_counter_neighbors() {
        for level in 0..=7 {
            let source = shadow_jobs(&shadow_registry(), 2, level);
            let p = 3 + usize::from(level);
            let draw_count = (p * (p + 1)) as u32;
            for family in FAMILIES {
                let job = Job::validate(
                    &source,
                    first_position(&source, family, level),
                    GENERATED_KIND,
                    0,
                )
                .unwrap();
                let (_, check_visits) = check_usage(family, p);
                for cap in VISIT_LIMIT - 1..=VISIT_LIMIT + 1 {
                    let mut usage = BuildUsage {
                        stage: StageUsage {
                            scalar_visits: cap - draw_count,
                            ..StageUsage::default()
                        },
                        ..BuildUsage::default()
                    };
                    let built = families::build(&job, &mut usage);
                    if cap <= VISIT_LIMIT {
                        assert!(built.is_ok());
                        assert_eq!(usage.stage.scalar_visits, cap);
                    } else {
                        assert!(matches!(
                            built,
                            Err(Error::InvalidRules("scalar visit limit"))
                        ));
                        assert_eq!(usage.draws.words, 0);
                    }

                    let mut check_usage = StageUsage {
                        scalar_visits: cap - check_visits,
                        ..StageUsage::default()
                    };
                    let mut input = InputSink::new(job.context().reservations().input);
                    let state = build(
                        &job,
                        &mut Streams::new(&job),
                        &mut input,
                        &mut StageUsage::default(),
                    )
                    .unwrap();
                    let [first, second] = witness_values(&state);
                    let answer = format!("{first},{second}");
                    let checked = check_turn(
                        &job.context(),
                        state,
                        TurnInput::Answer(&answer),
                        &mut check_usage,
                    );
                    if cap <= VISIT_LIMIT {
                        assert!(matches!(checked, Ok(Turn::Pass)));
                        assert_eq!(check_usage.scalar_visits, cap);
                    } else {
                        assert!(matches!(
                            checked,
                            Err(Error::InvalidRules("scalar visit limit"))
                        ));
                    }
                }
                for cells in CELL_LIMIT - 1..=CELL_LIMIT + 1 {
                    let mut usage = BuildUsage {
                        stage: StageUsage {
                            arithmetic_cells: cells,
                            ..StageUsage::default()
                        },
                        ..BuildUsage::default()
                    };
                    let built = families::build(&job, &mut usage);
                    let (_, attempt) = families::build(&job, &mut BuildUsage::default()).unwrap();
                    let mut check_usage = StageUsage {
                        arithmetic_cells: cells,
                        ..StageUsage::default()
                    };
                    let checked = attempt.check_turn(TurnInput::Answer("0,0"), &mut check_usage);
                    if cells <= CELL_LIMIT {
                        assert!(built.is_ok());
                        assert!(matches!(checked, Ok(Turn::Fail)));
                        assert_eq!(usage.stage.arithmetic_cells, cells);
                        assert_eq!(check_usage.arithmetic_cells, cells);
                    } else {
                        assert!(matches!(
                            built,
                            Err(Error::InvalidRules("arithmetic scratch limit"))
                        ));
                        assert_eq!(usage.draws.words, 0);
                        assert!(matches!(
                            checked,
                            Err(Error::InvalidRules("arithmetic scratch limit"))
                        ));
                    }
                }
            }
        }
    }

    #[test]
    fn maximum_order_neighbors_and_wrong_recipe_context() {
        let source = shadow_jobs(&shadow_registry(), 2, MAX_LEVEL);
        for family in FAMILIES {
            let position = first_position(&source, family, MAX_LEVEL);
            for level in MAX_LEVEL - 1..=MAX_LEVEL + 1 {
                let p = 3 + usize::from(level);
                let fields = vec![99; p * (p + 1)];
                let prescribed = Prescribed {
                    source: &source,
                    fields: &fields,
                    level,
                    input: None,
                };
                let job = Job::validate(&prescribed, position, GENERATED_KIND, 0).unwrap();
                let mut usage = BuildUsage::default();
                let built = families::build(&job, &mut usage);
                if level <= MAX_LEVEL {
                    built.unwrap();
                    assert_eq!(usage.draws.words as usize, p * (p + 1));
                } else {
                    assert!(matches!(built, Err(Error::InvalidRules("optima level"))));
                    assert_eq!(usage, BuildUsage::default());
                }
            }
        }
        let job = Job::validate(
            &source,
            first_position(&source, 10, MAX_LEVEL),
            GENERATED_KIND,
            0,
        )
        .unwrap();
        let other_family = Job::validate(
            &source,
            first_position(&source, 11, MAX_LEVEL),
            GENERATED_KIND,
            0,
        )
        .unwrap();
        let other_level =
            Job::validate(&source, first_position(&source, 10, 0), GENERATED_KIND, 0).unwrap();
        for wrong in [&other_family, &other_level] {
            let mut input = InputSink::new(job.context().reservations().input);
            let mut usage = StageUsage::default();
            let state = build(&job, &mut Streams::new(&job), &mut input, &mut usage).unwrap();
            let mut usage = StageUsage::default();
            assert!(matches!(
                check_turn(
                    &wrong.context(),
                    state,
                    TurnInput::Answer("0,0"),
                    &mut usage
                ),
                Err(Error::InvalidRules("optima state context"))
            ));
            assert_eq!(usage, StageUsage::default());
        }
    }

    #[test]
    fn malformed_answers_and_histories() {
        let source = shadow_jobs(&shadow_registry(), 1, 0);
        for family in FAMILIES {
            let position = first_position(&source, family, 0);
            let job = Job::validate(&source, position, GENERATED_KIND, 0).unwrap();
            let witness =
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
            let answer = GraphicDecoder(1)
                .decode_span(&witness[1..witness.len() - 1], 100)
                .unwrap();
            let (first, second) = answer.split_once(',').unwrap();
            for invalid in [
                format!("0{first},{second}"),
                format!("+{first},{second}"),
                format!("{first},-0"),
                format!("{first},9223372036854775808"),
                format!("{first},{second},"),
                first.to_owned(),
                format!("{first},\t{second}"),
            ] {
                let mut ids = vec![THINK_CLOSE];
                ids.extend(invalid.bytes().map(|b| {
                    if b == b'\t' {
                        LONG_SPACE
                    } else {
                        u32::from(b - 33)
                    }
                }));
                ids.push(END_OF_TEXT);
                assert_eq!(
                    history::replay(
                        &job,
                        &GraphicDecoder(1),
                        &ids,
                        Verdict::Fail,
                        &mut Counters::default()
                    ),
                    Ok(Verdict::Fail)
                );
            }
            let mut ids = witness.clone();
            ids[0] = THINK_OPEN;
            let mut double_close = vec![THINK_CLOSE];
            double_close.extend(&witness);
            let mut wrong_stop = witness.clone();
            *wrong_stop.last_mut().unwrap() = OBSERVATION;
            for bad in [vec![END_OF_TEXT], ids, double_close, wrong_stop] {
                assert_eq!(
                    history::replay(
                        &job,
                        &GraphicDecoder(1),
                        &bad,
                        Verdict::Fail,
                        &mut Counters::default()
                    ),
                    Ok(Verdict::Fail)
                );
            }
            assert_eq!(
                history::replay(
                    &job,
                    &GraphicDecoder(1),
                    &witness,
                    Verdict::Fail,
                    &mut Counters::default()
                ),
                Err(Error::InvalidCommitment("generated verdict"))
            );
            assert_eq!(
                history::replay(
                    &job,
                    &GraphicDecoder(1),
                    &witness[..witness.len() - 1],
                    Verdict::Pass,
                    &mut Counters::default()
                ),
                Err(Error::InvalidCommitment("truncated generated history"))
            );
            let mut extended = witness;
            extended.push(END_OF_TEXT);
            assert_eq!(
                history::replay(
                    &job,
                    &GraphicDecoder(1),
                    &extended,
                    Verdict::Pass,
                    &mut Counters::default()
                ),
                Err(Error::InvalidCommitment("extended generated history"))
            );
        }
    }
}
