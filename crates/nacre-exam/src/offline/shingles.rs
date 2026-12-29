use std::{collections::HashMap, hash::BuildHasher, io};

use super::{Workspace, workspace_allocation};
use find_shingle_pairs::{ShinglePairError, ShingleReason};

const WIDTH: usize = 13;

/// Find candidate pairs for private family review. Supply token slices for
/// original source records and complete loss streams before prompt wrappers.
/// Each slice is compared independently. Several slices can share an entry ID.
/// Empty slices contribute no tuples.
///
/// Returns distinct pairs in ascending ID order, with the smaller ID first.
/// Exact-copy decisions belong to [super::check_exact_copies].
/// For caller-selected limits, use [find_shingle_pairs::visit_with_limits].
pub fn find_shingle_pairs<Id: Ord + Clone>(
    streams: Vec<(Id, &[u32])>,
) -> io::Result<Vec<(Id, Id)>> {
    collect_pairs(streams, HashMap::new())
}

fn collect_pairs<'a, Id: Ord + Clone>(
    mut streams: Vec<(Id, &'a [u32])>,
    index: HashMap<&'a [u32], Vec<usize>, impl BuildHasher>,
) -> io::Result<Vec<(Id, Id)>> {
    let mut pairs = Vec::new();
    indexed_pairs(
        &mut streams,
        index,
        Workspace::new(usize::MAX),
        u64::MAX,
        |streams, pair| {
            pairs.try_reserve(1).map_err(io::Error::other)?;
            pairs.push((
                streams[pair.first].0.clone(),
                streams[pair.second].0.clone(),
            ));
            Ok(())
        },
    )
    .map_err(io::Error::other)?;
    pairs.reverse();
    Ok(pairs)
}

#[derive(Clone, Copy)]
struct Pair {
    first: usize,
    second: usize,
    reason: ShingleReason,
}

struct IndexedStream {
    first: usize,
    size: u128,
    reason: ShingleReason,
}

// Emit pairs in descending lexicographic order. The current group is the
// smaller ID. Traversing the output backward gives ascending order without
// a global sort or a separate set of runs.
fn indexed_pairs<'a, Id: Ord>(
    streams: &mut [(Id, &'a [u32])],
    mut index: HashMap<&'a [u32], Vec<usize>, impl BuildHasher>,
    mut workspace: Workspace,
    mut work: u64,
    mut emit: impl FnMut(&[(Id, &'a [u32])], Pair) -> Result<(), ShinglePairError>,
) -> Result<(), ShinglePairError> {
    let mut charge = |units| {
        work = work
            .checked_sub(units)
            .ok_or(ShinglePairError::WorkBudget)?;
        Ok::<(), ShinglePairError>(())
    };
    charge(streams.len() as u64)?;
    streams.sort_unstable_by(|a, b| b.0.cmp(&a.0));

    let mut previous = workspace.vec::<IndexedStream>(streams.len())?;
    let mut intersections = workspace.vec::<u128>(streams.len())?;
    intersections.resize(streams.len(), 0);
    let mut touched = workspace.vec::<usize>(streams.len())?;
    let mut matched = workspace.vec::<usize>(streams.len())?;
    for group in streams.chunk_by(|a, b| a.0 == b.0) {
        let first = previous.len();
        for (_, tokens) in group {
            let row = previous.len();
            let mut size = 0u128;
            if !tokens.is_empty() {
                for tuple in tokens.windows(WIDTH.min(tokens.len())) {
                    charge(1)?;
                    // Compare the full tuple, including its length, on a hash hit.
                    if !index.contains_key(tuple) {
                        workspace.charge::<(&[u32], Vec<usize>)>(1)?;
                        index.try_reserve(1).map_err(workspace_allocation)?;
                    }
                    let postings = index.entry(tuple).or_default();
                    if postings.last() == Some(&row) {
                        continue;
                    }
                    // Postings are in row order. Skip streams from this same ID.
                    for &other in postings.iter().take_while(|&&other| other < first) {
                        charge(1)?;
                        let count = &mut intersections[other];
                        if *count == 0 {
                            touched.push(other);
                        }
                        *count = count.checked_add(1).ok_or_else(count_overflow)?;
                    }
                    workspace.reserve_one(postings)?;
                    postings.push(row);
                    size = size.checked_add(1).ok_or_else(count_overflow)?;
                }
            }

            for other in touched.drain(..) {
                charge(1)?;
                let intersection = std::mem::take(&mut intersections[other]);
                let other_first = previous[other].first;
                let reason = shingle_reason(size, previous[other].size, intersection)?;
                if reason.jaccard || reason.containment {
                    let stored = &mut previous[other_first].reason;
                    if !stored.jaccard && !stored.containment {
                        matched.push(other_first);
                    }
                    stored.jaccard |= reason.jaccard;
                    stored.containment |= reason.containment;
                }
            }
            previous.push(IndexedStream {
                first,
                size,
                reason: ShingleReason::default(),
            });
        }
        matched.sort_unstable();
        for second in matched.drain(..) {
            charge(1)?;
            emit(
                streams,
                Pair {
                    first,
                    second,
                    reason: std::mem::take(&mut previous[second].reason),
                },
            )?;
        }
    }
    Ok(())
}

fn shingle_reason(a: u128, b: u128, intersection: u128) -> io::Result<ShingleReason> {
    let union = a
        .checked_add(b)
        .and_then(|sum| sum.checked_sub(intersection))
        .ok_or_else(count_overflow)?;
    let jaccard = intersection.checked_mul(5).ok_or_else(count_overflow)?
        >= union.checked_mul(4).ok_or_else(count_overflow)?;
    let containment = intersection.checked_mul(10).ok_or_else(count_overflow)?
        >= a.min(b).checked_mul(9).ok_or_else(count_overflow)?;
    Ok(ShingleReason {
        jaccard,
        containment,
    })
}

fn count_overflow() -> io::Error {
    io::Error::other("shingle count overflow")
}

/// Budgeted output for the shingle pair search.
pub mod find_shingle_pairs {
    use std::{collections::HashMap, fmt, fs::File, io};

    use super::{Pair, Workspace, indexed_pairs};
    use crate::offline::{SpillFile, spill_end};

    /// Thresholds met by at least one pair of streams belonging to these IDs.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct ShingleReason {
        pub jaccard: bool,
        pub containment: bool,
    }

    /// Independent limits for enumerating and storing passing pairs.
    pub struct ShingleBudget {
        /// Work units charge each input stream, shingle window, cross-entry
        /// posting visit, intersection check and emitted pair.
        pub work: u64,
        /// Working vectors and logical hash table entries in bytes, excluding
        /// the supplied streams, pair output and allocator overhead.
        pub workspace_bytes: usize,
        pub pair_bytes: usize,
    }

    #[derive(Debug)]
    pub enum ShinglePairError {
        /// Enumeration stopped before the complete pair list was available.
        WorkBudget,
        /// The pair list exceeded its memory budget and no scratch was supplied.
        PairBudget,
        /// The pair search could not allocate or count its candidate data.
        Search(io::Error),
        /// The scratch file could not hold or replay the pair list.
        Scratch(io::Error),
        /// The caller could not consume a pair.
        Visitor(io::Error),
    }

    impl fmt::Display for ShinglePairError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::WorkBudget => f.write_str("incomplete review: shingle work budget exhausted"),
                Self::PairBudget => f.write_str("shingle pair output needs scratch space"),
                Self::Search(error) => write!(f, "shingle pair search: {error}"),
                Self::Scratch(error) => write!(f, "shingle pair scratch: {error}"),
                Self::Visitor(error) => write!(f, "shingle pair visitor: {error}"),
            }
        }
    }

    impl std::error::Error for ShinglePairError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                Self::WorkBudget | Self::PairBudget => None,
                Self::Search(error) | Self::Scratch(error) | Self::Visitor(error) => Some(error),
            }
        }
    }

    impl From<io::Error> for ShinglePairError {
        fn from(error: io::Error) -> Self {
            Self::Search(error)
        }
    }

    /// Visit pairs with a heap limit on pair output. For bounds on the search
    /// itself as well, use [visit_with_limits].
    pub fn visit_with_budget<Id: Ord>(
        streams: Vec<(Id, &[u32])>,
        pair_bytes: usize,
        scratch: Option<&mut File>,
        visit: impl FnMut(&Id, &Id, ShingleReason) -> io::Result<()>,
    ) -> Result<(), ShinglePairError> {
        visit_with_limits(
            streams,
            ShingleBudget {
                work: u64::MAX,
                workspace_bytes: usize::MAX,
                pair_bytes,
            },
            scratch,
            visit,
        )
    }

    /// Visit every passing pair in ascending ID order, smaller ID first.
    /// If pair output outgrows its budget, overwrite the caller's private,
    /// disposable read/write scratch file. It must support random access with
    /// append mode disabled and provide an exclusive cursor. A zero pair
    /// budget puts every pair on disk.
    ///
    /// The visitor starts after all pairs have been found. Discard any
    /// partially consumed output if scratch replay or the visitor fails.
    pub fn visit_with_limits<Id: Ord>(
        streams: Vec<(Id, &[u32])>,
        budget: ShingleBudget,
        scratch: Option<&mut File>,
        visit: impl FnMut(&Id, &Id, ShingleReason) -> io::Result<()>,
    ) -> Result<(), ShinglePairError> {
        visit_with_spill(
            streams,
            budget,
            scratch.map(SpillFile::Borrowed).as_mut(),
            visit,
        )
    }

    /// Visit pairs using a delete-on-close file in an owner-private scratch directory.
    #[cfg(windows)]
    pub fn visit_with_private_scratch<Id: Ord>(
        streams: Vec<(Id, &[u32])>,
        budget: ShingleBudget,
        directory: &std::path::Path,
        visit: impl FnMut(&Id, &Id, ShingleReason) -> io::Result<()>,
    ) -> Result<(), ShinglePairError> {
        let mut scratch = SpillFile::create(directory).map_err(ShinglePairError::Scratch)?;
        visit_with_spill(streams, budget, Some(&mut scratch), visit)
    }

    pub(in crate::offline) fn visit_with_spill<Id: Ord>(
        mut streams: Vec<(Id, &[u32])>,
        budget: ShingleBudget,
        scratch: Option<&mut SpillFile<'_>>,
        mut visit: impl FnMut(&Id, &Id, ShingleReason) -> io::Result<()>,
    ) -> Result<(), ShinglePairError> {
        let mut output = PairOutput {
            memory: Vec::new(),
            max_pairs: budget.pair_bytes / size_of::<Pair>(),
            scratch,
            spill: None,
        };
        indexed_pairs(
            &mut streams,
            HashMap::new(),
            Workspace::new(budget.workspace_bytes),
            budget.work,
            |_, pair| output.push(pair),
        )?;
        output.visit(|pair| visit(&streams[pair.first].0, &streams[pair.second].0, pair.reason))
    }

    struct PairOutput<'a, 'file> {
        memory: Vec<Pair>,
        max_pairs: usize,
        scratch: Option<&'a mut SpillFile<'file>>,
        spill: Option<Spill<'a, 'file>>,
    }

    impl PairOutput<'_, '_> {
        fn push(&mut self, pair: Pair) -> Result<(), ShinglePairError> {
            if let Some(spill) = &mut self.spill {
                return spill.push(pair).map_err(ShinglePairError::Scratch);
            }
            if self.memory.len() < self.max_pairs {
                if self.memory.len() < self.memory.capacity() {
                    self.memory.push(pair);
                    return Ok(());
                }
                let extra = self
                    .memory
                    .len()
                    .max(1)
                    .min(self.max_pairs - self.memory.len());
                if self.memory.try_reserve_exact(extra).is_ok() {
                    self.memory.push(pair);
                    return Ok(());
                }
            }

            let scratch = self.scratch.take().ok_or(ShinglePairError::PairBudget)?;
            let mut spill = Spill::new(scratch).map_err(ShinglePairError::Scratch)?;
            for buffered in std::mem::take(&mut self.memory) {
                spill.push(buffered).map_err(ShinglePairError::Scratch)?;
            }
            spill.push(pair).map_err(ShinglePairError::Scratch)?;
            self.spill = Some(spill);
            Ok(())
        }

        fn visit(
            self,
            mut visit: impl FnMut(Pair) -> io::Result<()>,
        ) -> Result<(), ShinglePairError> {
            if let Some(spill) = self.spill {
                return spill.visit(visit);
            }
            for pair in self.memory.into_iter().rev() {
                visit(pair).map_err(ShinglePairError::Visitor)?;
            }
            Ok(())
        }
    }

    const ROW_BYTES: usize = size_of::<usize>();
    const RECORD_BYTES: usize = 2 * ROW_BYTES + 1;

    struct Spill<'a, 'file> {
        file: &'a mut SpillFile<'file>,
        bytes: u64,
        buffer: [u8; RECORD_BYTES * 256],
        buffered: usize,
    }

    impl<'a, 'file> Spill<'a, 'file> {
        fn new(file: &'a mut SpillFile<'file>) -> io::Result<Self> {
            file.start("shingle scratch uses append mode")?;
            Ok(Self {
                file,
                bytes: 0,
                buffer: [0; RECORD_BYTES * 256],
                buffered: 0,
            })
        }

        fn push(&mut self, pair: Pair) -> io::Result<()> {
            let bytes = spill_end(self.bytes, RECORD_BYTES as u64)?;
            if self.buffered == self.buffer.len() {
                self.flush()?;
            }
            let end = self.buffered + RECORD_BYTES;
            let record = &mut self.buffer[self.buffered..end];
            record[..ROW_BYTES].copy_from_slice(&pair.first.to_le_bytes());
            record[ROW_BYTES..2 * ROW_BYTES].copy_from_slice(&pair.second.to_le_bytes());
            record[2 * ROW_BYTES] =
                u8::from(pair.reason.jaccard) | (u8::from(pair.reason.containment) << 1);
            self.buffered = end;
            self.bytes = bytes;
            Ok(())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.file.admit(self.bytes)?;
            self.file.write_at(
                self.bytes - self.buffered as u64,
                &self.buffer[..self.buffered],
            )?;
            self.buffered = 0;
            Ok(())
        }

        fn visit(
            mut self,
            mut visit: impl FnMut(Pair) -> io::Result<()>,
        ) -> Result<(), ShinglePairError> {
            self.flush().map_err(ShinglePairError::Scratch)?;
            // Reuse the write buffer to read blocks starting from the end.
            while self.bytes != 0 {
                let bytes = self.bytes.min(self.buffer.len() as u64) as usize;
                self.bytes -= bytes as u64;
                self.file
                    .read_at(self.bytes, &mut self.buffer[..bytes])
                    .map_err(ShinglePairError::Scratch)?;
                for record in self.buffer[..bytes].rchunks_exact(RECORD_BYTES) {
                    let first = usize::from_le_bytes(record[..ROW_BYTES].try_into().unwrap());
                    let second =
                        usize::from_le_bytes(record[ROW_BYTES..2 * ROW_BYTES].try_into().unwrap());
                    let reason = ShingleReason {
                        jaccard: record[2 * ROW_BYTES] & 1 != 0,
                        containment: record[2 * ROW_BYTES] & 2 != 0,
                    };
                    visit(Pair {
                        first,
                        second,
                        reason,
                    })
                    .map_err(ShinglePairError::Visitor)?;
                }
            }
            Ok(())
        }
    }

    #[test]
    fn pilot_families_shingle_pair_budget() -> Result<(), Box<dyn std::error::Error>> {
        use crate::offline::{SpillFile, assert_append_rejected, test_scratch};
        use crate::offline::{
            find_shingle_pairs,
            find_shingle_pairs::{ShinglePairError, visit_with_budget},
        };

        let (mut scratch, path) = test_scratch(false)?;
        {
            let budget = 1024;
            let both_thresholds = ShingleReason {
                jaccard: true,
                containment: true,
            };
            for count in [64u32, 256, 1024] {
                let records: Vec<Vec<u32>> = (0..count)
                    .map(|record| (0..21).chain([21 + record]).collect())
                    .collect();
                let streams: Vec<_> = records
                    .iter()
                    .enumerate()
                    .rev()
                    .map(|(row, tokens)| {
                        let mut id = [0; 32];
                        id[..4].copy_from_slice(&(row as u32).to_be_bytes());
                        (id, tokens.as_slice())
                    })
                    .collect();
                let expected = find_shingle_pairs(streams.clone())?;
                assert_eq!(expected.len(), (count * (count - 1) / 2) as usize);
                assert!(expected.windows(2).all(|pair| pair[0] < pair[1]));
                assert!(expected.iter().all(|(a, b)| a < b));

                let mut in_memory = expected.iter();
                visit_with_budget(
                    streams.clone(),
                    expected.len() * size_of::<Pair>(),
                    None,
                    |a, b, reason| {
                        assert_eq!(Some(&(*a, *b)), in_memory.next());
                        assert_eq!(reason, both_thresholds);
                        Ok(())
                    },
                )?;
                assert!(in_memory.next().is_none());
                assert!(matches!(
                    visit_with_budget(streams.clone(), budget, None, |_, _, _| panic!(
                        "partial visitation"
                    )),
                    Err(ShinglePairError::PairBudget)
                ));

                let mut shuffled = streams;
                shuffled.rotate_left(count as usize / 3);
                let mut backing = SpillFile::Borrowed(&mut scratch);
                let mut output = super::find_shingle_pairs::PairOutput {
                    memory: Vec::new(),
                    max_pairs: budget / size_of::<Pair>(),
                    scratch: Some(&mut backing),
                    spill: None,
                };
                let mut peak_pair_bytes = 0;
                indexed_pairs(
                    &mut shuffled,
                    HashMap::new(),
                    Workspace::new(usize::MAX),
                    u64::MAX,
                    |_, pair| {
                        output.push(pair)?;
                        peak_pair_bytes =
                            peak_pair_bytes.max(output.memory.capacity() * size_of::<Pair>());
                        Ok(())
                    },
                )?;
                assert!(peak_pair_bytes > 0 && peak_pair_bytes <= budget);
                assert_eq!(output.memory.capacity(), 0);
                assert!(output.spill.is_some());
                let mut on_disk = expected.iter();
                output.visit(|pair| {
                    assert_eq!(
                        Some(&(shuffled[pair.first].0, shuffled[pair.second].0)),
                        on_disk.next()
                    );
                    assert_eq!(pair.reason, both_thresholds);
                    Ok(())
                })?;
                assert!(on_disk.next().is_none());
                assert_eq!(
                    scratch.metadata()?.len(),
                    (expected.len() * RECORD_BYTES) as u64
                );
            }

            let mut backing = SpillFile::Borrowed(&mut scratch);
            let probe = Spill::new(&mut backing)?;
            let records_per_block = probe.buffer.len() / RECORD_BYTES;
            for count in [
                records_per_block - 1,
                records_per_block,
                records_per_block + 1,
            ] {
                let mut spill = Spill::new(probe.file)?;
                for first in 0..count {
                    spill.push(Pair {
                        first,
                        second: first + 1,
                        reason: both_thresholds,
                    })?;
                }
                #[cfg(not(windows))]
                let SpillFile::Borrowed(file) = &spill.file;
                #[cfg(windows)]
                let SpillFile::Borrowed(file) = &spill.file else {
                    unreachable!("fixture supplied a borrowed file");
                };
                let flushed = file.metadata()?.len();
                let expected = if count > records_per_block {
                    spill.buffer.len() as u64
                } else {
                    0
                };
                println!(
                    "spill={count} records expected={expected} flushed bytes observed={flushed}"
                );
                assert_eq!(flushed, expected);
                let mut expected = (0..count).rev();
                spill.visit(|pair| {
                    assert_eq!(Some(pair.first), expected.next());
                    assert_eq!(pair.second, pair.first + 1);
                    assert_eq!(pair.reason, both_thresholds);
                    Ok(())
                })?;
                assert!(expected.next().is_none());
            }

            let streams = vec![(3, [0].as_slice()), (2, [0].as_slice())];
            let demand = size_of::<Pair>();
            for bytes in [demand - 1, demand, demand + 1] {
                let expected = bytes >= demand;
                let observed = visit_with_budget(streams.clone(), bytes, None, |a, b, _| {
                    assert_eq!((*a, *b), (2, 3));
                    Ok(())
                });
                println!("pair budget={bytes} bytes expected={expected} observed={observed:?}");
                match observed {
                    Ok(()) => assert!(expected),
                    Err(ShinglePairError::PairBudget) => assert!(!expected),
                    Err(error) => return Err(error.into()),
                }

                scratch.set_len(0)?;
                visit_with_budget(streams.clone(), bytes, Some(&mut scratch), |a, b, _| {
                    assert_eq!((*a, *b), (2, 3));
                    Ok(())
                })?;
                let expected_length = if expected { 0 } else { RECORD_BYTES as u64 };
                assert_eq!(scratch.metadata()?.len(), expected_length);
            }
            visit_with_budget(streams.clone(), 0, Some(&mut scratch), |a, b, reason| {
                assert_eq!((*a, *b), (2, 3));
                assert!(reason.jaccard && reason.containment);
                Ok(())
            })?;
            let mut append = test_scratch(true)?.0;
            match visit_with_budget(streams.clone(), 0, Some(&mut append), |_, _, _| {
                panic!("append scratch accepted")
            }) {
                Err(ShinglePairError::Scratch(error)) => {
                    assert_append_rejected(&error, "shingle scratch uses append mode");
                }
                result => panic!("unexpected append result: {result:?}"),
            }
            let mut read_only = File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))?;
            assert!(matches!(
                visit_with_budget(streams.clone(), 0, Some(&mut read_only), |_, _, _| panic!(
                    "read-only scratch accepted"
                )),
                Err(ShinglePairError::Scratch(_))
            ));
            assert!(matches!(
                visit_with_budget(streams, 0, Some(&mut scratch), |_, _, _| {
                    Err(io::Error::new(io::ErrorKind::Interrupted, "cancel review"))
                }),
                Err(ShinglePairError::Visitor(error)) if error.kind() == io::ErrorKind::Interrupted
            ));
        }
        let mut retried = Vec::new();
        visit_with_budget(
            vec![(3, [0].as_slice()), (2, [0].as_slice())],
            0,
            Some(&mut scratch),
            |&a, &b, _| {
                retried.push((a, b));
                Ok(())
            },
        )?;
        assert_eq!(retried, [(2, 3)]);
        drop(scratch);
        assert!(!path.try_exists()?);
        Ok(())
    }
}

#[test]
fn pilot_families_shingle_recall() -> io::Result<()> {
    use std::{cmp::Ordering::*, collections::BTreeSet, hash::Hasher};

    use crate::offline::{InventoryEntry, InventoryRole, check_exact_copies};

    fn tuples(tokens: &[u32]) -> BTreeSet<Vec<u32>> {
        match tokens.len() {
            0 => BTreeSet::new(),
            1..13 => BTreeSet::from([tokens.to_vec()]),
            len => (13..=len)
                .map(|end| tokens[end - 13..end].to_vec())
                .collect(),
        }
    }

    fn all_pairs(streams: &[(u16, &[u32])]) -> Vec<(u16, u16)> {
        let sets: Vec<_> = streams.iter().map(|(_, tokens)| tuples(tokens)).collect();
        let mut pairs = BTreeSet::new();
        for (i, &(a, _)) in streams.iter().enumerate() {
            for (j, &(b, _)) in streams.iter().enumerate().skip(i + 1) {
                let shared = sets[i].intersection(&sets[j]).count();
                let union = sets[i].union(&sets[j]).count();
                let smaller = sets[i].len().min(sets[j].len());
                if a != b
                    && shared != 0
                    && (shared >= (4 * union).div_ceil(5) || shared >= (9 * smaller).div_ceil(10))
                {
                    pairs.insert((a.min(b), a.max(b)));
                }
            }
        }
        pairs.into_iter().collect()
    }

    // Give every tuple the same hash to check full tuple equality on collisions.
    #[derive(Default)]
    struct ConstantHasher;
    impl Hasher for ConstantHasher {
        fn finish(&self) -> u64 {
            0
        }

        fn write(&mut self, _: &[u8]) {}
    }

    let mut fixtures = vec![
        (91, vec![0]),
        (1, vec![]),
        (90, (100..112).collect()),
        (31, (100..113).collect()),
        (40, vec![42; 13]),
        (5, (100..114).collect()),
        (32, (101..114).collect()),
        (9, vec![0]),
        (2, vec![]),
        (10, (100..112).collect()),
        (11, vec![100]),
        (6, (100..113).chain([999]).collect()),
        (60, vec![42; 31]),
        (41, vec![42; 12]),
        (61, vec![42; 14]),
        (51, vec![8_000]),
        (52, vec![8_000]),
        (51, vec![8_001]),
        (52, vec![8_002]),
        (51, vec![8_003]),
        (52, vec![8_003]),
        (52, vec![8_003]),
    ];
    let mut expected = BTreeSet::from([
        (5, 31),
        (5, 32),
        (6, 31),
        (9, 91),
        (10, 90),
        (40, 60),
        (40, 61),
        (51, 52),
        (60, 61),
    ]);

    // Change the shared count by one tuple on either side of equality.
    for (case, (a, b, shared, jaccard, containment)) in [
        (135, 135, 119, Less, Less),
        (135, 135, 120, Equal, Less),
        (135, 135, 121, Greater, Less),
        (10, 20, 8, Less, Less),
        (10, 20, 9, Less, Equal),
        (10, 20, 10, Less, Greater),
    ]
    .into_iter()
    .enumerate()
    {
        let start = 10_000 * (case as u32 + 1);
        let right_start = start + a - shared;
        let left: Vec<_> = (start..start + a + 12).collect();
        let right: Vec<_> = (right_start..right_start + b + 12).collect();
        let left_set = tuples(&left);
        let right_set = tuples(&right);
        let intersection = left_set.intersection(&right_set).count();
        let union = left_set.union(&right_set).count();
        assert_eq!(left_set.len(), a as usize, "case {case}");
        assert_eq!(right_set.len(), b as usize, "case {case}");
        assert_eq!(intersection, shared as usize, "case {case}");
        assert_eq!((5 * intersection).cmp(&(4 * union)), jaccard, "case {case}");
        assert_eq!(
            (10 * intersection).cmp(&(9 * left_set.len().min(right_set.len()))),
            containment,
            "case {case}"
        );

        let id = 100 + 2 * case as u16;
        fixtures.extend([(id + 1, right), (id, left)]);
        if jaccard != Less || containment != Less {
            expected.insert((id, id + 1));
        }
    }

    // A long shared prompt wrapper would join these otherwise unrelated bodies.
    let wrapper: Vec<u32> = (2000..2130).collect();
    let left = vec![3_000, 3_001];
    let right = vec![4_000, 4_001];
    let wrapped_left = [wrapper.as_slice(), left.as_slice()].concat();
    let wrapped_right = [wrapper.as_slice(), right.as_slice()].concat();
    assert_eq!(
        all_pairs(&[(71, &wrapped_left), (70, &wrapped_right)]),
        [(70, 71)]
    );
    fixtures.extend([(71, left), (70, right)]);

    let mut streams: Vec<_> = fixtures
        .iter()
        .map(|(id, tokens)| (*id, tokens.as_slice()))
        .collect();
    let expected: Vec<_> = expected.into_iter().collect();
    for _ in 0..2 {
        let oracle = all_pairs(&streams);
        assert_eq!(oracle, expected);
        assert_eq!(find_shingle_pairs(streams.clone())?, oracle);
        let index = HashMap::with_hasher(std::hash::BuildHasherDefault::<ConstantHasher>::new());
        assert_eq!(collect_pairs(streams.clone(), index)?, oracle);
        streams.reverse();
    }

    // A near pair can survive the exact-copy check because the complete arrays differ.
    let pass = check_exact_copies([5, 32].map(|id| InventoryEntry {
        id,
        role: InventoryRole::Proposed,
        original: None,
        rendering: None,
        tokens: Some(streams.iter().find(|row| row.0 == id).unwrap().1),
    }))
    .unwrap();
    assert_eq!(pass.proposed_ids(), &[5, 32]);

    let scale = u128::from(u64::MAX);
    assert!(shingle_reason(135 * scale, 135 * scale, 120 * scale)?.jaccard);
    assert_eq!(
        shingle_reason(u128::MAX, 1, 1).unwrap_err().to_string(),
        "shingle count overflow"
    );
    assert_eq!(
        shingle_reason(u128::MAX / 2, 0, 0).unwrap_err().to_string(),
        "shingle count overflow"
    );
    Ok(())
}
