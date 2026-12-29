//! Contextual preflight for an 08 compact filing.

use nacre_codec::{Decode, Encode, Hash, HashContext, Hasher, ListProof};
use nacre_ledger::{CompactFiling, ScoreAttestation, SettlementParameters};
use nacre_rules::{capacity::ScaledLimit, grants::ScoreRows, outcome::Schedule};

use crate::{BlockVersion, ComparisonShape, HeaderEnvelope};

use super::{super::*, row::ItemRow};

#[derive(Clone, Copy)]
pub(in crate::node) enum Form<'a> {
    Regular(&'a Schedule),
    Migration,
    /// `rows`: the founding comparison width of the active Pool policy.
    Safety {
        measured_migration: bool,
        rows: u64,
    },
}

/// What the evidence claims for its row: the signed result ID of a compact
/// Filing 1, or the exact wide row bytes of a public ItemDispute 4.
enum Claimed {
    Result(Hash),
    Row(Vec<u8>),
}

pub(in crate::node) struct Target {
    block: Hash,
    claimed: Claimed,
    path: ListProof,
    rows: ScoreRows,
    safety: bool,
    /// Tag 55 collects only against a backed sibling. Kind 70 exclusion
    /// applies to any mined sibling (16 Rows and evidence).
    backed: bool,
    pub comparison: u64,
    pub position: u64,
}

impl Target {
    /// Resolve the possible scored form from the common parent before any
    /// lookup by target ID. The schedule belongs to the original landing
    /// start, as resolved by the caller from checked history.
    pub fn from_history<D>(
        env: &Environment,
        order: &BlockHistory,
        parent: &Snapshot<D>,
        replacement: Option<Hash>,
        schedule: Option<&Schedule>,
        filing: CompactFiling<'_>,
    ) -> Result<Self> {
        require(parent.rules.terms.is_active(), "compact filing policy")?;
        let (_, rejection) = env.domain(order, parent)?;
        require(rejection.is_none(), "unscored rejection")?;
        let height = order
            .height()
            .checked_add(1)
            .ok_or(Failure::Invalid("height"))?;
        if let Some(live) = parent.upgrades.due(height) {
            require(live.capacity_candidate().is_some(), "unscored transition")?;
            let form = if parent.exams.active().is_safety() {
                Form::Safety {
                    measured_migration: true,
                    rows: parent.rules.order.safety_rows(),
                }
            } else {
                Form::Migration
            };
            return Self::new(filing, replacement, form);
        }
        let (_, start) = order.landing()?.ok_or(Failure::Invalid("filing landing"))?;
        let anchor = start
            .heights
            .start
            .checked_sub(1)
            .ok_or(Failure::Invalid("filing landing"))?;
        let form = if parent.exams.catalog_at(anchor).is_safety() {
            require(schedule.is_none(), "mixed filing exam policies")?;
            Form::Safety {
                measured_migration: false,
                rows: parent.rules.order.safety_rows(),
            }
        } else {
            Form::Regular(schedule.ok_or(Failure::Pending)?)
        };
        let target = Self::new(filing, replacement, form)?;
        let capacity = parent.capacity.exponents().landing(start.frozen);
        require(
            ScaledLimit::new(1, capacity.score).allows(u128::from(target.rows.regular)),
            "filing comparison allowance",
        )?;
        Ok(target)
    }

    pub fn new(
        filing: CompactFiling<'_>,
        replacement: Option<Hash>,
        form: Form<'_>,
    ) -> Result<Self> {
        require(
            replacement != Some(filing.block),
            "filing replacement target",
        )?;
        let path = ListProof::decode_exact(filing.path)?;
        let safety = matches!(form, Form::Safety { .. });
        if safety {
            require(
                66 + filing.path.len() <= nacre_codec::exam::SAFETY_FILING_BYTES,
                "safety filing length",
            )?;
        }
        let (shape, rows) = match form {
            Form::Safety {
                measured_migration,
                rows,
            } => Self::safety_shape(rows, measured_migration, path.count())?,
            Form::Migration => (ComparisonShape::migration(), ScoreRows::MIGRATION),
            Form::Regular(schedule) => {
                let accepted = path.count() / schedule.rows();
                let shape =
                    ComparisonShape::regular(BlockVersion::Active, Some(schedule), accepted)?;
                (shape, ScoreRows::regular(schedule.rows(), accepted))
            }
        };
        shape.check_counts(path.count(), path.count())?;
        let (comparison, position) = shape.locate(path.index())?;
        Ok(Self {
            block: filing.block,
            claimed: Claimed::Result(filing.result),
            path,
            rows,
            safety,
            backed: true,
            comparison,
            position,
        })
    }

    /// A public ItemDispute 4 naming a founding sibling, for kind 70
    /// exclusion: its row and path under the `rows`-wide shape of the
    /// sibling height (the active Pool policy's rows), with or without
    /// backing. `measured_migration` is the checked parent's schedule for
    /// that height.
    pub fn safety_dispute(proof: &[u8], rows: u64, measured_migration: bool) -> Result<Self> {
        use nacre_codec::exam::{SAFETY_DISPUTE_BYTES, SafetyDispute};

        require(proof.len() <= SAFETY_DISPUTE_BYTES, "proof length")?;
        let dispute = SafetyDispute::decode_exact(proof)?;
        let path_bytes = dispute.path.encode_to_vec().len();
        let row = proof
            .get(34..proof.len().saturating_sub(path_bytes))
            .ok_or(Failure::Invalid("item dispute row"))?
            .to_vec();
        let (shape, rows) = Self::safety_shape(rows, measured_migration, dispute.path.count())?;
        shape.check_counts(dispute.path.count(), dispute.path.count())?;
        let (comparison, position) = shape.locate(dispute.path.index())?;
        require(
            (dispute.item.comparison, dispute.item.position) == (comparison, position),
            "item dispute position",
        )?;
        Ok(Self {
            block: dispute.block,
            claimed: Claimed::Row(row),
            path: dispute.path,
            rows,
            safety: true,
            backed: false,
            comparison,
            position,
        })
    }

    /// The founding comparison list of `count` rows, `rows_per_comparison`
    /// each: one measured migration comparison, or ordinary comparisons 1..n.
    fn safety_shape(
        rows_per_comparison: u64,
        measured_migration: bool,
        count: u64,
    ) -> Result<(ComparisonShape, ScoreRows)> {
        let pairs = count / rows_per_comparison;
        if measured_migration {
            require(pairs == 1, "safety migration filing count")?;
        }
        let regular = pairs
            .checked_sub(u64::from(measured_migration))
            .ok_or(Failure::Invalid("safety filing count"))?;
        Ok((
            ComparisonShape::safety_rows(rows_per_comparison, measured_migration, regular)?,
            ScoreRows {
                rows_per_comparison,
                migration: measured_migration,
                regular,
            },
        ))
    }

    /// Whether tag 55 collection requires the sibling's bond and score.
    pub fn backed(&self) -> bool {
        self.backed
    }

    pub fn block(&self) -> Hash {
        self.block
    }

    pub fn index(&self) -> u64 {
        self.path.index()
    }

    pub fn path(&self) -> &ListProof {
        &self.path
    }

    /// Run on the authenticated mined header and body tips before opening the
    /// detached payloads. A migration uses its resolved outcome's terms and
    /// the small comparison with no improvement reward.
    pub fn verify_backing(
        &self,
        parent: &SettledLedger,
        net: Net,
        envelope: &HeaderEnvelope,
        raw: &[u8],
        terms: SettlementParameters,
        tips: &[u128],
    ) -> Result<ScoreAttestation> {
        self.verify_score(parent, net, envelope, raw, terms, tips, false)?
            .ok_or(Failure::Invalid("unbacked filing"))
    }

    /// The same checks with an unbacked sibling, which has no score and
    /// which only a kind 70 target accepts. `repair` is the authenticated
    /// body's standalone repair selector: its single comparison 1 carries
    /// no improvement subsidy.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_score(
        &self,
        parent: &SettledLedger,
        net: Net,
        envelope: &HeaderEnvelope,
        raw: &[u8],
        terms: SettlementParameters,
        tips: &[u128],
        repair: bool,
    ) -> Result<Option<ScoreAttestation>> {
        if envelope.id() != self.block || h(HashContext::BlockHeader, raw) != self.block {
            return Err(Failure::Pending);
        }
        BlockVersion::for_terms(&terms).check(envelope.version())?;
        let header = envelope.fields();
        require(
            terms.is_active()
                && header.parameters == terms.hash()
                && tips.len() == header.tx_count as usize
                && header.item_count == self.path.count(),
            "filing header binding",
        )?;
        let exposure = tips
            .iter()
            .try_fold(0u128, |sum, &tip| sum.checked_add(tip))
            .ok_or(Failure::Invalid("sibling tips overflow"))?;
        let score = filing::verify_filing_score(
            parent, raw, net, header, terms, self.rows, exposure, repair,
        )?;
        require(score.is_some() || !self.backed, "unbacked filing")?;
        Ok(score)
    }

    /// Bind the filing to the actual row from the checked sibling cursor and
    /// its authenticated comparison endpoints.
    pub fn check_row(
        &self,
        row: ItemRow<'_>,
        draw: Hash,
        before: Hash,
        after: Hash,
        header: &BlockHeader,
    ) -> Result<()> {
        require(
            (row.comparison, row.position) == (self.comparison, self.position),
            "filing row coordinates",
        )?;
        if self.safety {
            let result = nacre_codec::exam::safety_result_id(row.raw, draw, before, after);
            return self.check_result(result, header);
        }
        let mut digest = Hasher::new(HashContext::ExamResult);
        for bytes in [&[3, 0][..], &draw, &before, &after, row.raw] {
            digest.update(bytes);
        }
        let digest = digest.finalize();
        self.check_result(digest, header)
    }

    /// Authenticate a raw result ID from the sibling scan before detached reads.
    /// An ItemDispute 4 claims the row itself, so its path alone binds the ID.
    pub fn check_result(&self, digest: Hash, header: &BlockHeader) -> Result<()> {
        let claimed = match &self.claimed {
            Claimed::Result(result) => digest == *result,
            Claimed::Row(_) => true,
        };
        require(
            claimed
                && self.path.verify(
                    &digest,
                    &header.item_root,
                    self.index(),
                    header.item_count,
                    u64::MAX,
                ),
            "filing path",
        )
    }

    /// Bind the committed row of the sibling scan: its result ID for a
    /// compact Filing, its exact bytes and result path for an ItemDispute 4.
    pub fn check_committed(&self, raw: &[u8], result: Hash, header: &BlockHeader) -> Result<()> {
        if let Claimed::Row(row) = &self.claimed {
            require(row.as_slice() == raw, "filing item")?;
        }
        self.check_result(result, header)
    }
}
