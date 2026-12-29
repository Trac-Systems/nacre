//! Public adjudication of one policy-1 item (03:748–762, 06 policy 1
//! disputes, 08 §6.5). Incoming ItemDispute 3 evidence, a saved verdict
//! rechecked on restart and a fault found by a private sample all reach one
//! two-job verifier on the retained panel: the named job on both layouts,
//! both run to completion, no other row and no reporter-supplied answer.
//!
//! Binding always precedes scoring. The node deduplicates by the
//! authenticated (block, flat index) only after [`Evidence::bind`], charges
//! the peer and target meters before [`adjudicate`] and records, relays and
//! journals the result independently of any filing or payment.

use nacre_codec::{Decode, Hash, ListProof, Reader, VarU64, exam::QUOTAS};
use nacre_exam::families::{self, GENERATED_KIND};
use nacre_rules::outcome::Schedule;

use super::super::{
    Environment, Failure, Result, archive, capacity::MemoryAllowance, items::Panel, require,
};
use super::history::{GeneratedJobs, generated_scratch, history_failure};
use super::row::ScoreRow;
use crate::{BlockHeader, BlockVersion};

const VERSION: u16 = 3;
const STORED: u64 = crate::shape::STORED_ROWS;
/// 05: 1..64 IDs per guard history, 1..128f per outcome history, f ≤ 126.
const GUARD_IDS: u64 = 64;
const GENERATED_IDS: u64 = 128 * 126;
const BOUNDS: &str = "item dispute position";

/// The 06 replay diagnostics of a completed two-job verdict.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::node) enum Reason {
    /// Both ScoreRows and histories reproduced. Rejects only this complaint.
    Correct,
    /// Any score, check or history ID difference, or an objective 03
    /// arithmetic invalidity, on either side.
    Mismatch,
}

impl Reason {
    pub fn of(upheld: bool) -> Self {
        if upheld {
            Self::Mismatch
        } else {
            Self::Correct
        }
    }

    pub fn upheld(self) -> bool {
        self == Self::Mismatch
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Correct => "item-correct",
            Self::Mismatch => "item-mismatch",
        }
    }
}

/// The fields of `ItemDispute = 3:u16, block:Hash, item:ItemResult,
/// path:ListProof` that are decidable from its bytes alone. A well-formed
/// complaint about a target that is not installed waits. A malformed one
/// proves nothing whichever target it names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::node) struct Evidence {
    pub target: Hash,
    pub comparison: u64,
    pub position: u64,
    pub index: u64,
    pub count: u64,
}

impl Evidence {
    /// `None` for another version, which keeps its historical route.
    pub fn read(proof: &[u8]) -> Result<Option<Self>> {
        let mut r = Reader::new(proof);
        if u16::decode(&mut r)? != VERSION {
            return Ok(None);
        }
        require(
            proof.len() as u64 <= archive::proof_limit(BlockVersion::Active),
            "proof length",
        )?;
        let target = Hash::decode(&mut r)?;
        let comparison = u64::decode(&mut r)?;
        let position = u64::decode(&mut r)?;
        let kind = u8::decode(&mut r)?;
        require(kind == kind_at(position), "item dispute kind")?;
        u32::decode(&mut r)?;
        for _ in 0..2 {
            ScoreRow::read(&mut r, kind)?;
        }
        let cap = match kind {
            17..=24 => GUARD_IDS,
            25 => GENERATED_IDS,
            _ => 0,
        };
        if cap > 0 {
            for _ in 0..2 {
                skip_history(&mut r, cap)?;
            }
        }
        let path = ListProof::decode_exact(r.remaining_bytes())?;
        let (index, count) = (path.index(), path.count());
        require(coordinates_fit(comparison, position, index, count), BOUNDS)?;
        Ok(Some(Self {
            target,
            comparison,
            position,
            index,
            count,
        }))
    }

    /// Bind to the installed target's retained rows, its original draw and
    /// consecutive models. Nothing is scored on a failed binding.
    pub fn bind(&self, panel: &Panel, header: &BlockHeader, proof: &[u8]) -> Result<usize> {
        require(
            header.id_for(BlockVersion::Active) == self.target && header.item_count == self.count,
            "proof target",
        )?;
        let index = panel.authenticate(header, proof)?;
        require(index as u64 == self.index, "item proof index")?;
        Ok(index)
    }
}

/// `ItemDispute = 4:u16, block:Hash, item:SafetyItem, path:ListProof` of
/// the founding profile, decided from its bytes alone: one wide row of a
/// founding comparison (1552 rows under policy 2, 1008 under policy 3) and
/// its path. Binding uses the installed founding target's retained rows and
/// their width, so a complaint about another target waits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::node) struct SafetyEvidence {
    pub target: Hash,
    pub index: u64,
    pub count: u64,
    comparison: u64,
    position: u64,
}

impl SafetyEvidence {
    /// `None` for another version, which keeps its own route.
    pub fn read(proof: &[u8]) -> Result<Option<Self>> {
        use nacre_codec::exam::{SAFETY_DISPUTE_BYTES, SAFETY_DISPUTE_VERSION, SafetyDispute};
        let mut r = Reader::new(proof);
        if u16::decode(&mut r)? != SAFETY_DISPUTE_VERSION {
            return Ok(None);
        }
        require(proof.len() <= SAFETY_DISPUTE_BYTES, "proof length")?;
        let dispute = SafetyDispute::decode_exact(proof)?;
        let (index, count) = (dispute.path.index(), dispute.path.count());
        let (comparison, position) = (dispute.item.comparison, dispute.item.position);
        // The target's policy is known only at binding: here the
        // coordinates fit one founding width.
        require(
            [nacre_codec::exam::SAFETY_ROWS, nacre_codec::exam::TEXT_ROWS]
                .into_iter()
                .any(|rows| {
                    safety_coordinates_fit(comparison, position, index, count, rows as u64)
                }),
            BOUNDS,
        )?;
        Ok(Some(Self {
            target: dispute.block,
            index,
            count,
            comparison,
            position,
        }))
    }

    /// Bind to the installed founding target's checked BlockHeader 8, its
    /// retained wide rows, original draw and consecutive models.
    pub fn bind(&self, panel: &Panel, header: &BlockHeader, proof: &[u8]) -> Result<usize> {
        require(
            panel.is_safety()
                && header.id_for(BlockVersion::Founding) == self.target
                && header.item_count == self.count
                && safety_coordinates_fit(
                    self.comparison,
                    self.position,
                    self.index,
                    self.count,
                    panel.rows_per_comparison(),
                ),
            "proof target",
        )?;
        let index = panel.authenticate(header, proof)?;
        require(index as u64 == self.index, "item proof index")?;
        Ok(index)
    }
}

/// `index = rows × (comparison + m − 1) + position`, with `m = 1` only for
/// the measured migration comparison 0 of a single-comparison list.
fn safety_coordinates_fit(
    comparison: u64,
    position: u64,
    index: u64,
    count: u64,
    rows: u64,
) -> bool {
    if position >= rows || count == 0 || !count.is_multiple_of(rows) || index >= count {
        return false;
    }
    let pair = match comparison {
        0 if count == rows => 0,
        0 => return false,
        comparison => comparison - 1,
    };
    pair.checked_mul(rows)
        .and_then(|offset| offset.checked_add(position))
        == Some(index)
}

/// The single two-job verifier for an authenticated policy-1 row. It
/// regenerates only the named job from the frozen seed and row coordinates
/// and runs it on both layouts. A local backend, model or tokenizer failure
/// proves nothing and returns its pending error.
pub(in crate::node) fn adjudicate(
    panel: &Panel,
    index: usize,
    env: &Environment,
    memory: MemoryAllowance,
) -> Result<Reason> {
    Ok(Reason::of(panel.recheck_dispute(index, env, memory)?))
}

/// A private sample's fault becomes a proven fault only through the same
/// intake, binding and two-job verifier as a peer's ItemDispute 3, so the
/// recorded and relayed bytes are exactly what any validator upholds.
pub(in crate::node) fn confirm_sampled(
    panel: &Panel,
    header: &BlockHeader,
    proof: &[u8],
    env: &Environment,
    memory: MemoryAllowance,
) -> Result<usize> {
    let evidence = Evidence::read(proof)?.ok_or(Failure::Invalid("sampled proof version"))?;
    let index = evidence.bind(panel, header, proof)?;
    if !adjudicate(panel, index, env, memory)?.upheld() {
        return Err(Failure::Pending);
    }
    Ok(index)
}

/// Scratch of the named generated job, live beside both endpoint models
/// while it runs, so the dispute's endpoint phase must hold it too. The
/// reservations come from the band alone, so any seed sizes the same job
/// without generating it.
pub(in crate::node) fn job_scratch(schedule: &Schedule, position: u64) -> Result<u128> {
    if position < STORED {
        return Ok(0);
    }
    let bands = schedule.bands();
    let band = bands[bands.partition_point(|band| band.first() <= position) - 1];
    let ordinal = u32::try_from(position - band.first()).map_err(|_| Failure::Invalid(BOUNDS))?;
    let source = GeneratedJobs {
        seed: [0; 32],
        schedule,
    };
    let job = families::Job::validate(&source, position, GENERATED_KIND, ordinal)
        .map_err(history_failure)?;
    Ok(generated_scratch(&job))
}

fn kind_at(position: u64) -> u8 {
    let mut end = 0;
    QUOTAS
        .iter()
        .position(|&quota| {
            end += u64::from(quota);
            position < end
        })
        .map_or(25, |kind| kind as u8)
}

fn skip_history(r: &mut Reader<'_>, cap: u64) -> Result<()> {
    let count = VarU64::decode(r)?.0;
    require((1..=cap).contains(&count), "item history count")?;
    let ids = r.take(count as usize * 4)?;
    require(
        ids.as_chunks::<4>()
            .0
            .iter()
            .all(|id| u32::from_le_bytes(*id) < nacre_text::VOCAB_SIZE),
        "item history ID",
    )
}

/// `index = R × (comparison + m − 1) + position` with `m = 1` only for the
/// 1544-row migration comparison 0, `position < R`, `1544 ≤ R` and `R`
/// dividing a regular count. The path already guarantees `index < count`.
fn coordinates_fit(comparison: u64, position: u64, index: u64, count: u64) -> bool {
    match comparison {
        0 => count == STORED && index == position,
        1 => index == position && count >= STORED,
        _ => {
            let pairs = comparison - 1;
            index.checked_sub(position).is_some_and(|offset| {
                let rows = offset / pairs;
                offset.is_multiple_of(pairs)
                    && rows > position
                    && rows >= STORED
                    && count.is_multiple_of(rows)
                    && count / rows >= comparison
            })
        }
    }
}

#[cfg(test)]
#[test]
fn safety_dispute_coordinates() {
    for (rows, other) in [(1552, 1008), (1008, 1552)] {
        let fit = |c, p, i, n| safety_coordinates_fit(c, p, i, n, rows);
        assert!(fit(1, 0, 0, rows));
        assert!(fit(1, rows - 1, rows - 1, rows));
        assert!(fit(3, 7, 2 * rows + 7, 3 * rows));
        assert!(fit(0, 9, 9, rows));
        for (comparison, position, index, count) in [
            (0, 9, 9, 2 * rows),
            (1, rows, rows, 2 * rows),
            (2, 0, 0, 2 * rows),
            (3, 0, 2 * rows, 2 * rows),
            (1, 0, 0, crate::shape::STORED_ROWS),
            (1, 0, 0, other),
            (1, 0, 0, 0),
        ] {
            assert!(
                !fit(comparison, position, index, count),
                "{comparison} {position} {index} {count}"
            );
        }
    }
}

#[cfg(test)]
pub(in crate::node) fn fits_for_test(
    comparison: u64,
    position: u64,
    index: u64,
    count: u64,
) -> bool {
    coordinates_fit(comparison, position, index, count)
}
