//! Mandatory history checks for the authenticated policy-1 panel.

use nacre_codec::{Error, Hash};
use nacre_exam::families::{
    self, Counters, GENERATED_KIND, InputLimit, JobSource, Reservations, ResolvedJob, Verdict,
    WorkLimits,
};
use nacre_rules::outcome::{FamilyClass, FamilyNotImplemented, GenerationKey, Schedule};
use nacre_scorer::{
    F,
    cost::{OUTCOME_BUILD, OUTCOME_CHECK},
};
use nacre_text::{Tokenizer, VOCAB_SIZE};

use crate::{BlockVersion, ComparisonShape};

use super::super::{Failure, Result, capacity::MemoryAllowance, require, scoring::Job};
use super::panel_memory::ScoreReservation;
use super::row::{ItemRow, ItemRows, RowLayout};

pub(super) struct GeneratedJobs<'a> {
    pub(super) seed: Hash,
    pub(super) schedule: &'a Schedule,
}

impl JobSource for GeneratedJobs<'_> {
    type Key = GenerationKey;
    type Refusal = FamilyNotImplemented;

    fn resolve(&self, position: u64) -> families::Result<ResolvedJob<GenerationKey>, Self> {
        let key = self
            .schedule
            .job(self.seed, position)
            .map_err(|_| families::Error::InvalidCommitment("generated position"))?;
        let bands = self.schedule.bands();
        let band = bands[bands.partition_point(|band| band.first() <= position) - 1];
        let input = match band.family().class {
            FamilyClass::Short => InputLimit::AtMost(band.input_ids()),
            FamilyClass::Retrieval => InputLimit::Exact(band.input_ids()),
        };
        let factor = band.factor();
        Ok(ResolvedJob {
            key,
            seed: key.seed,
            family: key.family,
            generator: key.generator,
            level: key.level,
            factor,
            ordinal: key.ordinal,
            reservations: Reservations {
                input,
                output_ids: band.output_ids(),
                decoded_bytes: band.decoded_bytes(),
                build_work: OUTCOME_BUILD * u128::from(factor),
                check_work: OUTCOME_CHECK * u128::from(factor),
            },
        })
    }

    fn family_not_implemented(id: u64, generator: u16) -> FamilyNotImplemented {
        FamilyNotImplemented { id, generator }
    }

    fn word(key: &GenerationKey, stream: u8, index: u32) -> Hash {
        key.word(stream, index).expect("validated schedule level")
    }

    fn pick(
        key: &GenerationKey,
        stream: u8,
        index: u32,
        n: u64,
    ) -> std::result::Result<u32, Error> {
        key.pick(stream, index, n)
    }
}

pub(super) fn history_failure(error: families::Error<FamilyNotImplemented>) -> Failure {
    match error {
        families::Error::FamilyNotImplemented(_) => Failure::Unsupported,
        families::Error::PendingDependency(_) => Failure::Pending,
        families::Error::InvalidRules(field) | families::Error::InvalidCommitment(field) => {
            Failure::Invalid(field)
        }
    }
}

pub(super) fn generated_scratch(job: &families::Job<GeneratedJobs<'_>>) -> u128 {
    let resolved = job.resolved();
    let limits = resolved.reservations;
    let work = WorkLimits::for_family(resolved.family);
    // Include growth of the prefix and output, the copied wire IDs, decoder
    // buffers, sparse B-tree nodes and signed arithmetic cells. Only one
    // attempt and one endpoint's scratch are live at a time.
    32 * 1024
        + 16 * (limits.input.ids() + limits.output_ids) as u128
        + 8 * limits.decoded_bytes as u128
        + 96 * work.swap_entries as u128
        + 64 * work.arithmetic_cells.unwrap_or(0) as u128
}

/// Bind history checking to the same frozen schedule used to read the rows.
/// The caller authenticates the draw, seed, tokenizer and body and preflights
/// full consensus work before opening this scan.
pub(in crate::node) struct HistoryVerifier<'a> {
    layout: RowLayout<'a>,
    generated: GeneratedJobs<'a>,
    tokenizer: Option<&'a Tokenizer>,
    memory: MemoryAllowance,
}

impl<'a> HistoryVerifier<'a> {
    pub fn new(
        layout: RowLayout<'a>,
        seed: Hash,
        tokenizer: Option<&'a Tokenizer>,
        memory: MemoryAllowance,
    ) -> Result<Self> {
        require(
            layout.version == BlockVersion::Active,
            "policy-1 history layout",
        )?;
        let schedule = layout
            .schedule
            .ok_or(Failure::Invalid("missing history schedule"))?;
        Ok(Self {
            layout,
            generated: GeneratedJobs { seed, schedule },
            tokenizer,
            memory,
        })
    }

    /// Validate every row and shared endpoint before invoking any history
    /// checker. The second cursor lags by one comparison and borrows the same
    /// authenticated body bytes. The visitor sees each verified endpoint once
    /// per position, including failures, with engine counters for kind 25.
    /// Keep observations tentative until the whole scan has succeeded.
    pub fn verify_panel(
        &self,
        wire: &[u8],
        header_count: u64,
        shape: ComparisonShape,
        stored_jobs: &[Job],
        mut visit: impl FnMut(&ItemRow<'_>, usize, Option<Counters>),
    ) -> Result<()> {
        let rows = || ItemRows::new(wire, header_count, shape, Some(self.layout));
        let current = rows()?;
        if shape.item_count() == 0 {
            return Ok(());
        }
        require(
            stored_jobs.len() == nacre_exam::DRAW_ROWS,
            "stored history jobs",
        )?;
        let mut previous = rows()?;
        for row in current {
            let row = row?;
            if row.comparison > 1 {
                let earlier = previous
                    .next()
                    .ok_or(Failure::Invalid("missing shared endpoint"))??;
                require(
                    earlier.scores[1] == row.scores[0] && earlier.histories[1] == row.histories[0],
                    "shared score endpoint",
                )?;
            }
        }
        for row in rows()? {
            let row = row?;
            let first = usize::from(row.comparison > 1);
            self.check_row(&row, first, stored_jobs, &mut visit)?;
        }
        Ok(())
    }

    fn check_row(
        &self,
        row: &ItemRow<'_>,
        first: usize,
        stored_jobs: &[Job],
        visit: &mut impl FnMut(&ItemRow<'_>, usize, Option<Counters>),
    ) -> Result<()> {
        if row.kind < 17 {
            for side in first..2 {
                visit(row, side, None);
            }
            return Ok(());
        }
        let tokenizer = self.tokenizer.ok_or(Failure::Pending)?;
        if row.kind == GENERATED_KIND {
            let job = families::Job::validate(&self.generated, row.position, row.kind, row.ordinal)
                .map_err(history_failure)?;
            self.memory.reserve_scoring(
                ScoreReservation::GeneratedHistoryJob,
                generated_scratch(&job),
            )?;
            for side in first..2 {
                let ids: Vec<_> = row.histories[side].tokens().collect();
                let mut counters = Counters::default();
                let claimed = if row.scores[side].value == F {
                    Verdict::Pass
                } else {
                    Verdict::Fail
                };
                families::history::replay(&job, tokenizer, &ids, claimed, &mut counters)
                    .map_err(history_failure)?;
                visit(row, side, Some(counters));
            }
        } else {
            let job = &stored_jobs[row.position as usize];
            let Job::Generation(guard, _) = job else {
                return Err(Failure::Invalid("stored guard job"));
            };
            self.memory.reserve_scoring(
                ScoreReservation::StoredHistoryJob,
                guard.evaluation_scratch_bytes(8192) + 64 * size_of::<u32>() as u128,
            )?;
            for side in first..2 {
                let ids: Vec<_> = row.histories[side].tokens().collect();
                job.validate_guard_history(
                    &ids,
                    VOCAB_SIZE as usize,
                    row.scores[side].value,
                    Some(tokenizer),
                )?;
                visit(row, side, None);
            }
        }
        Ok(())
    }
}
