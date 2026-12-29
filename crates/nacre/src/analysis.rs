//! Read-only pairing for already reviewed audit inputs. The caller supplies
//! the frozen draw order and endpoint identities from the independent review.

#[path = "analysis/behavior.rs"]
pub(crate) mod behavior;
#[path = "analysis/cost.rs"]
pub(crate) mod cost;
#[path = "analysis/effect.rs"]
pub(crate) mod effect;
#[path = "analysis/retention.rs"]
pub(crate) mod retention;
#[path = "analysis/time.rs"]
pub(crate) mod time;
#[path = "analysis/uncertainty.rs"]
pub(crate) mod uncertainty;

use std::{io, mem::size_of};

use nacre_codec::Hash;
use nacre_exam::{DRAW_ROWS, LOSS_TARGETS, QUOTAS};
use nacre_scorer::arithmetic::F;

const BASE_PANELS_PER_PACK: usize = 4;
const LOSS_KINDS: usize = 7;
const TARGETS_PER_ROW: u16 = 128;
const MAX_LOSS_SUM: u64 = TARGETS_PER_ROW as u64 * 525 * F;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Endpoint {
    pub checkpoint: Hash,
    pub model: Hash,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct RowKey {
    pub pack: Hash,
    pub panel: Hash,
    pub draw: Hash,
    pub kind: u8,
    /// The original effective bucket ordinal, independent of draw order.
    pub ordinal: u32,
    pub family: Hash,
}

#[derive(Clone, Copy)]
pub(crate) struct FrozenRow {
    pub kind: u8,
    pub ordinal: u32,
    pub family: Hash,
    pub project: Hash,
}

pub(crate) struct FrozenPanel<'a> {
    pub id: Hash,
    pub draw: Hash,
    /// All 1544 rows in committed draw order, including graded and guard rows.
    pub rows: &'a [FrozenRow],
}

pub(crate) struct FrozenPack<'a> {
    pub id: Hash,
    /// Complete quota panels added by the frozen plan before scoring.
    pub additional_panels: usize,
    pub panels: &'a [FrozenPanel<'a>],
}

pub(crate) struct FrozenComparison<'a> {
    pub arm: Hash,
    /// Baseline, then comparison. Distinct checkpoints may have the same model.
    pub endpoints: [Endpoint; 2],
    /// Families must be disjoint across all panels. Analyze a deliberate repeat
    /// on a previously seen panel in a separate comparison.
    pub packs: &'a [FrozenPack<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Score<T> {
    Loss {
        targets: u16,
        sum: u64,
    },
    /// A caller-owned graded or guard payload carried through the join.
    Behavior(T),
}

#[derive(Clone, Copy)]
pub(crate) struct Observation<T> {
    pub key: RowKey,
    pub project: Hash,
    pub arm: Hash,
    pub endpoint: Endpoint,
    pub score: Score<T>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Resource {
    Reader,
    Memory,
    Work,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Budget {
    remaining: [usize; 3],
}

impl Budget {
    /// Reader calls (including EOF), temporary buffer bytes, and logical work.
    /// The caller meters transport and any storage behind the reader itself.
    pub(crate) fn new(reader: usize, memory: usize, work: usize) -> Self {
        Self {
            remaining: [reader, memory, work],
        }
    }

    pub(crate) fn remaining(&self, resource: Resource) -> usize {
        self.remaining[resource as usize]
    }

    fn charge(&mut self, resource: Resource, units: usize) -> Result<()> {
        let remaining = &mut self.remaining[resource as usize];
        *remaining = remaining
            .checked_sub(units)
            .ok_or(Error::Budget(resource))?;
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) enum Error {
    Budget(Resource),
    Overflow,
    Allocation,
    Invalid(&'static str),
    Count {
        field: &'static str,
        expected: usize,
        actual: usize,
    },
    Unmatched(usize),
    Duplicate(usize),
    Targets(u16),
    RawLoss(u64),
    UnequalModelLoss(usize),
    Reader(io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Budget(resource) => write!(out, "paired analysis exhausted {resource:?}"),
            Self::Overflow => out.write_str("paired analysis arithmetic overflow"),
            Self::Allocation => out.write_str("paired analysis allocation failed"),
            Self::Invalid(field) => write!(out, "invalid paired analysis {field}"),
            Self::Count {
                field,
                expected,
                actual,
            } => {
                write!(
                    out,
                    "paired analysis {field} expected {expected}, found {actual}"
                )
            }
            Self::Unmatched(record) => write!(out, "unmatched endpoint record {record}"),
            Self::Duplicate(record) => write!(out, "duplicate endpoint record {record}"),
            Self::Targets(actual) => write!(out, "expected 128 loss targets, found {actual}"),
            Self::RawLoss(actual) => write!(out, "raw loss {actual} exceeds {MAX_LOSS_SUM}"),
            Self::UnequalModelLoss(record) => {
                write!(
                    out,
                    "unequal raw loss for the same model at endpoint record {record}"
                )
            }
            Self::Reader(error) => error.fmt(out),
        }
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct PairedRow<T> {
    pub key: RowKey,
    pub project: Hash,
    pack_position: usize,
    scores: [Option<Score<T>>; 2],
}

impl<T: Copy> PairedRow<T> {
    pub(crate) fn scores(&self) -> [Score<T>; 2] {
        self.scores
            .map(|score| score.expect("complete endpoint pair"))
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct PairedRows<T> {
    pub arm: Hash,
    pub endpoints: [Endpoint; 2],
    rows: Vec<PairedRow<T>>,
}

impl<T: Copy> PairedRows<T> {
    pub(crate) fn rows(&self) -> &[PairedRow<T>] {
        &self.rows
    }

    pub(crate) fn loss_summary(&self, budget: &mut Budget) -> Result<LossSummary> {
        summarize(&self.rows, budget)
    }

    /// Panel position in committed pack and panel order.
    pub(crate) fn panel_loss_summary(
        &self,
        panel: usize,
        budget: &mut Budget,
    ) -> Result<LossSummary> {
        let (panels, _) = self.rows.as_chunks::<DRAW_ROWS>();
        let rows = panels.get(panel).ok_or(Error::Invalid("panel position"))?;
        summarize(rows, budget)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LossSummary {
    pub old_ticks: u128,
    pub new_ticks: u128,
    pub reduction_ticks: i128,
    /// Divide each numerator by this value to get exact nats per target.
    pub denominator: u128,
}

fn count(field: &'static str, expected: usize, actual: usize) -> Result<()> {
    if actual != expected {
        return Err(Error::Count {
            field,
            expected,
            actual,
        });
    }
    Ok(())
}

pub(crate) fn layout<T>(panels: usize) -> Result<(usize, usize)> {
    let rows = panels.checked_mul(DRAW_ROWS).ok_or(Error::Overflow)?;
    let bytes = |width| {
        rows.checked_mul(width)
            .filter(|&bytes| bytes <= isize::MAX as usize)
            .ok_or(Error::Overflow)
    };
    let memory = bytes(size_of::<PairedRow<T>>())?
        .checked_add(bytes(size_of::<usize>())?)
        .ok_or(Error::Overflow)?;
    Ok((rows, memory))
}

/// The callback sees only complete pairs, in the frozen pack, panel and draw
/// order. Its temporary memory reservation is released on success or error.
/// Calls to the reader and work already reached remain charged.
pub(crate) fn with_pairs<T: Copy, O>(
    frozen: &FrozenComparison<'_>,
    budget: &mut Budget,
    read: impl FnMut() -> io::Result<Option<Observation<T>>>,
    evaluate: impl FnOnce(&PairedRows<T>, &mut Budget) -> Result<O>,
) -> Result<O> {
    if frozen.packs.is_empty() {
        return Err(Error::Invalid("empty pack set"));
    }
    budget.charge(Resource::Work, frozen.packs.len())?;
    let panels = frozen.packs.iter().try_fold(0usize, |total, pack| {
        let expected = BASE_PANELS_PER_PACK
            .checked_add(pack.additional_panels)
            .ok_or(Error::Overflow)?;
        count("panels per pack", expected, pack.panels.len())?;
        total.checked_add(expected).ok_or(Error::Overflow)
    })?;
    let (len, memory) = layout::<T>(panels)?;
    budget.charge(Resource::Memory, memory)?;
    let result = join(frozen, len, budget, read).and_then(|pairs| evaluate(&pairs, budget));
    budget.remaining[Resource::Memory as usize] += memory;
    result
}

fn join<T: Copy>(
    frozen: &FrozenComparison<'_>,
    len: usize,
    budget: &mut Budget,
    mut read: impl FnMut() -> io::Result<Option<Observation<T>>>,
) -> Result<PairedRows<T>> {
    let records = len.checked_mul(2).ok_or(Error::Overflow)?;
    let lookup_work = len.next_power_of_two().ilog2() as usize + 1;
    let sort_work = len.checked_mul(lookup_work).ok_or(Error::Overflow)?;

    if frozen.endpoints[0].checkpoint == frozen.endpoints[1].checkpoint {
        return Err(Error::Invalid("repeated checkpoint"));
    }
    let same_model = frozen.endpoints[0].model == frozen.endpoints[1].model;
    budget.charge(Resource::Work, len)?;
    for pack in frozen.packs {
        for panel in pack.panels {
            count("rows per panel", DRAW_ROWS, panel.rows.len())?;
            let mut rows = panel.rows.iter();
            for (kind, quota) in QUOTAS.into_iter().enumerate() {
                if !rows
                    .by_ref()
                    .take(quota as usize)
                    .all(|row| usize::from(row.kind) == kind)
                {
                    return Err(Error::Invalid("frozen kind quotas or order"));
                }
            }
        }
    }

    let mut rows = Vec::new();
    let mut index = Vec::new();
    rows.try_reserve_exact(len).map_err(|_| Error::Allocation)?;
    index
        .try_reserve_exact(len)
        .map_err(|_| Error::Allocation)?;
    for (pack_position, pack) in frozen.packs.iter().enumerate() {
        for panel in pack.panels {
            for row in panel.rows {
                rows.push(PairedRow {
                    key: RowKey {
                        pack: pack.id,
                        panel: panel.id,
                        draw: panel.draw,
                        kind: row.kind,
                        ordinal: row.ordinal,
                        family: row.family,
                    },
                    project: row.project,
                    pack_position,
                    scores: [None, None],
                });
            }
        }
    }

    // Sort only the index. Charge each sort and adjacent validation pass in
    // logical row steps based on the index length and its binary search depth.
    let panels = len / DRAW_ROWS;
    budget.charge(Resource::Work, panels * lookup_work)?;
    index.extend((0..len).step_by(DRAW_ROWS));
    index.sort_unstable_by_key(|&i| (rows[i].key.pack, rows[i].key.draw));
    for pair in index.windows(2) {
        let [a, b] = [&rows[pair[0]], &rows[pair[1]]];
        if a.key.pack == b.key.pack {
            if a.pack_position != b.pack_position {
                return Err(Error::Invalid("duplicate pack"));
            }
            if a.key.draw == b.key.draw {
                return Err(Error::Invalid("duplicate draw in pack"));
            }
        }
    }

    budget.charge(Resource::Work, sort_work)?;
    index.clear();
    index.extend(0..len);
    index.sort_unstable_by_key(|&i| &rows[i].key.family);
    for pair in index.windows(2) {
        let [a, b] = [&rows[pair[0]].key, &rows[pair[1]].key];
        if a.family == b.family {
            let reason = if a.pack == b.pack {
                "duplicate family in pack"
            } else {
                "duplicate family in comparison"
            };
            return Err(Error::Invalid(reason));
        }
    }

    budget.charge(Resource::Work, sort_work)?;
    index.clear();
    index.extend(0..len);
    index.sort_unstable_by_key(|&i| &rows[i].key);
    for pair in index.windows(2) {
        let [first, second] = [pair[0], pair[1]];
        let [a, b] = [rows[first].key, rows[second].key];
        if (a.pack, a.panel) == (b.pack, b.panel) {
            if first / DRAW_ROWS != second / DRAW_ROWS {
                return Err(Error::Invalid("duplicate panel in pack"));
            }
            if (a.kind, a.ordinal) == (b.kind, b.ordinal) {
                return Err(Error::Invalid("duplicate ordinal within panel kind"));
            }
        }
    }

    for record in 0..records {
        budget.charge(Resource::Reader, 1)?;
        let observation = read().map_err(Error::Reader)?.ok_or(Error::Count {
            field: "endpoint records",
            expected: records,
            actual: record,
        })?;
        budget.charge(Resource::Work, lookup_work)?;
        let position = index
            .binary_search_by(|&i| rows[i].key.cmp(&observation.key))
            .map_err(|_| Error::Unmatched(record))?;
        let row = &mut rows[index[position]];
        let endpoint = frozen
            .endpoints
            .iter()
            .position(|&id| id == observation.endpoint)
            .filter(|_| observation.arm == frozen.arm && observation.project == row.project)
            .ok_or(Error::Unmatched(record))?;
        if row.scores[endpoint].is_some() {
            return Err(Error::Duplicate(record));
        }
        match observation.score {
            Score::Loss { targets, sum } if usize::from(row.key.kind) < LOSS_KINDS => {
                if targets != TARGETS_PER_ROW {
                    return Err(Error::Targets(targets));
                }
                if sum > MAX_LOSS_SUM {
                    return Err(Error::RawLoss(sum));
                }
                if same_model
                    && let Some(Score::Loss { sum: other, .. }) = row.scores[1 - endpoint]
                    && sum != other
                {
                    return Err(Error::UnequalModelLoss(record));
                }
            }
            Score::Behavior(_) if usize::from(row.key.kind) >= LOSS_KINDS => {}
            _ => return Err(Error::Invalid("score kind")),
        }
        row.scores[endpoint] = Some(observation.score);
    }
    budget.charge(Resource::Reader, 1)?;
    if read().map_err(Error::Reader)?.is_some() {
        return Err(Error::Count {
            field: "endpoint records",
            expected: records,
            actual: records + 1,
        });
    }

    // Exactly one record per slot was inserted and every record had a slot.
    Ok(PairedRows {
        arm: frozen.arm,
        endpoints: frozen.endpoints,
        rows,
    })
}

pub(crate) fn add_loss_ticks(total: [u128; 2], increment: [u128; 2]) -> Result<[u128; 2]> {
    Ok([
        total[0].checked_add(increment[0]).ok_or(Error::Overflow)?,
        total[1].checked_add(increment[1]).ok_or(Error::Overflow)?,
    ])
}

fn summarize<T: Copy>(rows: &[PairedRow<T>], budget: &mut Budget) -> Result<LossSummary> {
    let loss_families = LOSS_TARGETS / usize::from(TARGETS_PER_ROW);
    let (panels, remainder) = rows.as_chunks::<DRAW_ROWS>();
    debug_assert!(remainder.is_empty(), "checked panel sizes");
    budget.charge(Resource::Work, panels.len() * loss_families)?;
    let mut ticks = [0; 2];
    for panel in panels {
        for row in &panel[..loss_families] {
            let sums = row.scores().map(|score| match score {
                Score::Loss { sum, .. } => u128::from(sum),
                Score::Behavior(_) => unreachable!("checked loss kind"),
            });
            ticks = add_loss_ticks(ticks, sums)?;
        }
    }
    let [old_ticks, new_ticks] = ticks;
    let reduction_ticks = i128::try_from(old_ticks).map_err(|_| Error::Overflow)?
        - i128::try_from(new_ticks).map_err(|_| Error::Overflow)?;
    // Every panel has quota[k] rows of kind k. Multiplying its stratum mean
    // by quota[k]/1000 cancels the stratum count exactly. Sum raw ticks across
    // equal-sized panels and divide once, with no intermediate rounding.
    let denominator = (panels.len() as u128) * (LOSS_TARGETS as u128) * u128::from(F);
    Ok(LossSummary {
        old_ticks,
        new_ticks,
        reduction_ticks,
        denominator,
    })
}
