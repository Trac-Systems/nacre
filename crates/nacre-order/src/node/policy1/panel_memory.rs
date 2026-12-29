//! Memory held by a wide panel scan and by its subsequent causal checks.

use nacre_codec::{Hash, Hasher, MerkleFrontier};
use nacre_exam::families::WorkLimits;
use nacre_rules::outcome::{Band, FACTORS, FamilyClass, MAX_POOL_BYTES, Observation, Schedule};

use super::columns::{ComparisonColumns, StoredEntry};
use super::stats::BandTally;
use crate::outcome_settlement::PairedStatistics;

/// Memory charged at the owners of the active production and check phases.
#[derive(Clone, Copy, Debug)]
pub(in crate::node) enum ScoreReservation {
    ProducerRows,
    ProducerJob,
    ProducerBackend,
    TemplateRows,
    TemplateScan,
    CheckedRows,
    CheckedBackend,
    StoredHistoryJob,
    GeneratedHistoryJob,
    CausalJob,
    ReplayPanelRows,
    ReplayPanelScan,
    ReplayCheckedRows,
    ReplayJob,
    ReplayBackend,
}

impl ScoreReservation {
    pub fn planned(self, bytes: u128) -> u128 {
        #[cfg(test)]
        let bytes = reservations::requested(self, bytes);
        bytes
    }
}

pub(in crate::node) struct PanelMemory {
    pub retained: u128,
    pub scan: u128,
    pub job: u128,
}

impl PanelMemory {
    pub fn new(body: u128, rows: u64, schedule: Option<&Schedule>) -> Self {
        let stored = crate::shape::STORED_ROWS;
        // The header can claim any count. The planner needs only an upper
        // bound for shapes that can fit in the body it has acquired.
        let rows = u128::from(rows).min(body / 39);
        let width = schedule.map_or(stored, Schedule::rows);
        let pairs = rows / u128::from(width);
        let generated = rows.saturating_sub(u128::from(stored));
        // Without the historical schedule, each nonempty band has at least
        // 16 positions. An active migration has no generated bands.
        let bands = schedule.map_or(generated / 16, |s| s.bands().len() as u128);
        let ordinals = u128::from(stored) * size_of::<u32>() as u128;
        let retained = body
            + ordinals
            + (pairs + 1) * size_of::<Hash>() as u128
            + 2 * pairs * size_of::<ComparisonColumns>() as u128
            + bands * (size_of::<Band>() + 2 * size_of::<Observation>()) as u128;
        // Two cursors borrow the same bytes. One comparison's band
        // accumulators are live alongside the completed statistics.
        // Draw hashing encodes the stored rows and all Plan levels. A Pool
        // roster entry occupies 12 bytes, including entries without bands.
        let draw_row = 1 + 2 * size_of::<u32>() + 2 * size_of::<Hash>();
        let draw_wire = 96 + u128::from(stored) * draw_row as u128 + (MAX_POOL_BYTES / 12) as u128;
        let scan = size_of::<MerkleFrontier>() as u128
            + (4 * size_of::<Hasher>() + 2 * size_of::<super::row::ItemRow<'_>>()) as u128
            + u128::from(stored) * (2 * size_of::<StoredEntry>()) as u128
            + pairs * (size_of::<PairedStatistics>() + size_of::<ComparisonColumns>()) as u128
            + bands * (4 * size_of::<Band>() + 4 * size_of::<BandTally>()) as u128
            + 3 * draw_wire;
        let job = schedule.map_or_else(
            || {
                if generated == 0 {
                    0
                } else {
                    workspace(3, FamilyClass::Retrieval, FACTORS[7])
                }
            },
            |s| {
                s.bands()
                    .iter()
                    .map(|band| workspace(band.family().id, band.family().class, band.factor()))
                    .max()
                    .unwrap_or(0)
            },
        );
        Self {
            retained,
            scan,
            job,
        }
    }
}

fn workspace(family: u64, class: FamilyClass, factor: u16) -> u128 {
    let input = class.input_ids(factor) as u128;
    let factor = u128::from(factor);
    let work = WorkLimits::for_family(family);
    // Same live buffers as the per-job history and causal preflight.
    32 * 1024
        + 16 * (input + 128 * factor)
        + 8 * 8192 * factor
        + 96 * work.swap_entries as u128
        + 64 * work.arithmetic_cells.unwrap_or(0) as u128
}

#[cfg(test)]
pub(in crate::node) mod reservations {
    use super::ScoreReservation;
    use std::cell::Cell;

    const COUNT: usize = ScoreReservation::ReplayBackend as usize + 1;

    #[derive(Clone, Copy, Default)]
    pub struct Charge {
        pub count: usize,
        pub max_bytes: u128,
    }

    #[derive(Clone, Copy, Default)]
    pub struct Observed([Charge; COUNT]);

    impl Observed {
        pub fn charge(&self, phase: ScoreReservation) -> Charge {
            self.0[phase as usize]
        }
    }

    thread_local! {
        static OBSERVED: Cell<Option<Observed>> = const { Cell::new(None) };
        static OMIT: Cell<Option<ScoreReservation>> = const { Cell::new(None) };
    }

    pub fn measure<T>(run: impl FnOnce() -> T) -> (T, Observed) {
        struct Clear;
        impl Drop for Clear {
            fn drop(&mut self) {
                OBSERVED.set(None);
                OMIT.set(None);
            }
        }

        assert!(OBSERVED.replace(Some(Observed::default())).is_none());
        let _clear = Clear;
        if let Ok(requested) = std::env::var("NACRE_TEST_OMIT_SCORE_RESERVATION") {
            use ScoreReservation::*;

            let phase = [
                ProducerRows,
                ProducerJob,
                ProducerBackend,
                TemplateRows,
                TemplateScan,
                CheckedRows,
                CheckedBackend,
                StoredHistoryJob,
                GeneratedHistoryJob,
                CausalJob,
                ReplayPanelRows,
                ReplayPanelScan,
                ReplayCheckedRows,
                ReplayJob,
                ReplayBackend,
            ]
            .into_iter()
            .find(|phase| format!("{phase:?}") == requested)
            .expect("known scoring reservation");
            OMIT.set(Some(phase));
        }
        let result = run();
        (
            result,
            OBSERVED.get().expect("active reservation measurement"),
        )
    }

    pub fn requested(phase: ScoreReservation, bytes: u128) -> u128 {
        if OMIT
            .get()
            .is_some_and(|omitted| omitted as usize == phase as usize)
        {
            0
        } else {
            bytes
        }
    }

    pub fn record(phase: ScoreReservation, bytes: u128) {
        if bytes != 0
            && let Some(mut observed) = OBSERVED.get()
        {
            let charge = &mut observed.0[phase as usize];
            charge.count += 1;
            charge.max_bytes = charge.max_bytes.max(bytes);
            OBSERVED.set(Some(observed));
        }
    }
}
