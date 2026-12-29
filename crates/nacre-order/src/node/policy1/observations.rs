//! Policy-1 difficulty evidence from checked regular histories.

use nacre_codec::Hash;
use nacre_exam::families::GENERATED_KIND;
use nacre_rules::outcome::Observation;
use nacre_scorer::F;
use nacre_text::Tokenizer;

use crate::ComparisonShape;

use super::super::{Failure, Result, capacity::MemoryAllowance, require, scoring::Job};
use super::{
    history::HistoryVerifier,
    row::{ItemRows, RowLayout},
};

/// Check the histories and retain only the first baseline's tested probes.
/// The caller binds the shape to the header count and the rows to the Draw
/// and models, and stages the evidence until settlement and forward checks pass.
pub(in crate::node) fn verify_panel(
    layout: RowLayout<'_>,
    seed: Hash,
    tokenizer: Option<&Tokenizer>,
    memory: MemoryAllowance,
    wire: &[u8],
    shape: ComparisonShape,
    stored_jobs: &[Job],
) -> Result<Vec<Observation>> {
    let schedule = layout
        .schedule
        .ok_or(Failure::Invalid("missing observation schedule"))?;
    // Check framing before reserving the observation buffer.
    ItemRows::new(wire, shape.item_count(), shape, Some(layout))?;
    let bands = schedule.bands();
    let regular = shape.index(1, 0).is_ok();
    // Frozen bands are ordered by family and level. The last band of each
    // family is the tested band. Disabled families have no bands.
    let tested = bands.iter().enumerate().filter_map(|(i, band)| {
        (regular
            && bands
                .get(i + 1)
                .is_none_or(|next| next.family().id != band.family().id))
        .then_some(band)
    });
    let count = tested.clone().count();
    let memory = memory.reserve(count as u128 * size_of::<Observation>() as u128)?;
    let mut observations = Vec::with_capacity(count);
    let mut tested = tested.peekable();
    let mut first_jobs = [false; 16];
    let mut ordinal = 0;
    let verifier = HistoryVerifier::new(layout, seed, tokenizer, memory)?;
    verifier.verify_panel(
        wire,
        shape.item_count(),
        shape,
        stored_jobs,
        |row, side, _| {
            if row.comparison == 1
                && side == 0
                && row.kind == GENERATED_KIND
                && let Some(band) = tested.peek()
                && row.position == band.first() + ordinal as u64
                && row.ordinal as usize == ordinal
            {
                first_jobs[ordinal] = row.scores[0].value == F;
                ordinal += 1;
                if ordinal == first_jobs.len() {
                    observations.push(Observation {
                        id: band.family().id,
                        level: band.level(),
                        first_jobs,
                    });
                    tested.next();
                    ordinal = 0;
                }
            }
        },
    )?;
    require(observations.len() == count, "incomplete baseline probes")?;
    Ok(observations)
}
