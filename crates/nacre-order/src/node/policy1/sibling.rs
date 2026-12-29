//! The closed 08 §6.5 sibling stream checks for a compact filing.

use super::{
    super::{
        body::{Body, BodyBounds, BodyPrefix, PackageStream, check_package_length},
        coverage::Page,
        *,
    },
    filing::Target,
    row::{ItemRow, RowLayout},
    transition::{DecodePath, intersect_wire},
};
use crate::{BlockVersion, ComparisonShape, HeaderEnvelope};
use nacre_codec::{Hasher, VarU64, exam::QUOTAS, merkle_root_iter};
use nacre_ledger::{ScoreAttestation, SettlementParameters};
use nacre_rules::{admission::RegistrationStart, capacity::ScaledLimit, outcome::Schedule};

#[derive(Clone, Copy)]
pub(in crate::node) enum Form<'a> {
    /// The landing anchor's schedule.
    Regular(&'a Schedule),
    /// The executed migration's small Draw 2 and candidate from preflight.
    Migration {
        transition: Hash,
        draw: Hash,
        candidate: Hash,
    },
    /// A founding landing: BlockBody 8 with 1552 wide rows per accepted
    /// edit and no Plan.
    Safety,
    /// A founding measured migration: BlockBody 8 with the transition and
    /// one 1552-row comparison 0 of the safety migration draw against the
    /// candidate from preflight.
    SafetyMigration {
        transition: Hash,
        draw: Hash,
        candidate: Hash,
    },
}

impl Form<'_> {
    /// The body and header version the form is read under.
    fn version(self) -> BlockVersion {
        match self {
            Self::Safety | Self::SafetyMigration { .. } => BlockVersion::Founding,
            Self::Regular(_) | Self::Migration { .. } => BlockVersion::Active,
        }
    }
}

pub(in crate::node) struct Context<'a> {
    pub path: &'a DecodePath,
    pub form: Form<'a>,
    pub parent_manifest: &'a Manifest,
}

impl Context<'_> {
    pub fn bounds<D>(
        &self,
        order: &BlockHistory,
        parent: &Snapshot<D>,
        header: &BlockHeader,
        starts: &BTreeMap<u64, RegistrationStart>,
    ) -> Result<BodyBounds> {
        let migration = self.path.migration;
        let live = parent.capacity.exponents();
        let prior = order.sibling_wire_limits(header, migration)?;
        let (limits, max_edits) = match self.form {
            Form::Migration { .. } | Form::SafetyMigration { .. } => {
                require(migration && starts.is_empty(), "sibling migration form")?;
                let selected = self.path.rules.order.capacity().wire_limits(live, []);
                (intersect_wire(prior, selected), 0)
            }
            Form::Regular(schedule) => {
                require(
                    !migration && self.parent_manifest.model_hash() == parent.release.point.model,
                    "sibling parent model",
                )?;
                let (_, start) = order.landing()?.ok_or(Failure::Invalid("filing landing"))?;
                let effective = live.landing(start.frozen);
                let terms = super::price::PriceTerms::from_table(&parent.rules.table)?;
                let priced = super::price::ScheduledPrice::new(
                    terms,
                    self.parent_manifest,
                    schedule,
                    effective,
                )?;
                let promised = parent.ledger.ledger().promised_bounty_work(header.height)?;
                let slots = priced
                    .limits(live, parent.parent_delivery.service, promised)?
                    .slots;
                let winners = ScaledLimit::new(
                    parent.rules.registrations.winners,
                    start.frozen.registration,
                );
                let cap = u64::try_from(winners.charge_limit()).unwrap_or(u64::MAX);
                (prior, slots.min(cap))
            }
            Form::Safety => {
                require(
                    !migration && self.parent_manifest.model_hash() == parent.release.point.model,
                    "sibling parent model",
                )?;
                // The edits a founding landing body may carry under replay.
                let slots = super::super::replay::ReplayBounds::new(order, parent, false)?
                    .body(false)
                    .max_edits;
                (prior, slots)
            }
        };
        Ok(BodyBounds {
            live: limits,
            landing: (!migration).then_some(limits),
            max_edits,
            migration,
        })
    }
}

/// The one row selected by the filing, borrowed from the authenticated body.
pub(in crate::node) struct ClaimedRow<'a> {
    raw: &'a [u8],
    result: Hash,
    /// The coverage page the body lists after its rows.
    page: Option<Page>,
}

impl<'a> ClaimedRow<'a> {
    pub fn check_commitment(&self, filing: &Target, header: &BlockHeader) -> Result<()> {
        filing.check_committed(self.raw, self.result, header)
    }

    /// The exact row bytes the sibling's item root commits.
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// The caller independently reconstructs the named prefix and its draw.
    pub fn bind(
        self,
        filing: &Target,
        layout: RowLayout<'_>,
        draw: Hash,
        before: Hash,
        after: Hash,
        header: &BlockHeader,
    ) -> Result<ItemRow<'a>> {
        let expected = if layout.is_safety() {
            BlockVersion::Founding
        } else {
            BlockVersion::Active
        };
        expected.check(layout.version)?;
        let row = layout.read_exact_row(self.raw, filing.comparison, filing.position)?;
        filing.check_row(row, draw, before, after, header)?;
        Ok(row)
    }
}

pub(in crate::node) struct Authenticated<'a> {
    pub header: HeaderEnvelope,
    pub prefix: BodyPrefix<'a>,
    pub tips: Vec<u128>,
    /// None only for an unbacked sibling named by kind 70 evidence.
    pub score: Option<ScoreAttestation>,
    pub claim: ClaimedRow<'a>,
    pub parts: u64,
}

pub(in crate::node) struct Backing<'a> {
    pub net: Net,
    pub ledger: &'a SettledLedger,
    pub terms: SettlementParameters,
    pub model: Hash,
}

pub(in crate::node) struct Framed<'wire, 'context> {
    pub prefix: BodyPrefix<'wire>,
    raw: &'wire [u8],
    rows: &'wire [u8],
    shape: ComparisonShape,
    schedule: Option<&'context Schedule>,
    migration: Option<(Hash, Hash)>,
    limits: nacre_rules::capacity::WireLimits,
    version: BlockVersion,
}

impl<'wire, 'context> Framed<'wire, 'context> {
    pub fn read(
        raw: &'wire [u8],
        header: &BlockHeader,
        rules: &Rules,
        starts: &BTreeMap<u64, RegistrationStart>,
        bounds: BodyBounds,
        form: Form<'context>,
        supplied: &BTreeMap<Hash, Vec<u8>>,
    ) -> Result<Self> {
        let version = form.version();
        if header.verify_body_id(raw).is_err() {
            return Err(Body::bad_sibling_body_copy(
                raw, header, rules, starts, &bounds, version, supplied,
            ));
        }
        require(raw.len() as u128 <= bounds.live.body, "sibling body bytes")?;
        Body::check_wire_length(raw.len() as u64, header, bounds.live, version)?;
        let (prefix, mut rows, detached) =
            BodyPrefix::read(raw, header, rules, starts, &bounds, version)?;
        // The supplement of a BlockBody 8 page follows the payloads. The
        // package stream checks the exact length once the page is read
        // after the rows.
        if version == BlockVersion::Founding {
            require(
                raw.len() as u128 + detached <= u128::from(header.package_bytes),
                "package length",
            )?;
        } else {
            check_package_length(raw, header, detached)?;
        }
        let (shape, schedule, migration) = match form {
            Form::Safety => {
                require(
                    !bounds.migration && prefix.transition.is_none(),
                    "sibling transition",
                )?;
                let improvement = prefix
                    .improvement
                    .as_ref()
                    .ok_or(Failure::Invalid("filing improvement"))?;
                let root =
                    merkle_root_iter(improvement.edits.iter().map(|edit| edit.opening.commit));
                require(root == improvement.root, "sibling registration root")?;
                (
                    ComparisonShape::safety_rows(
                        rules.order.safety_rows(),
                        false,
                        improvement.edits.len() as u64,
                    )?,
                    None,
                    None,
                )
            }
            Form::Regular(schedule) => {
                require(
                    !bounds.migration && prefix.transition.is_none(),
                    "sibling transition",
                )?;
                let improvement = prefix
                    .improvement
                    .as_ref()
                    .ok_or(Failure::Invalid("filing improvement"))?;
                let root =
                    merkle_root_iter(improvement.edits.iter().map(|edit| edit.opening.commit));
                require(root == improvement.root, "sibling registration root")?;
                (
                    ComparisonShape::regular(
                        BlockVersion::Active,
                        Some(schedule),
                        improvement.edits.len() as u64,
                    )?,
                    Some(schedule),
                    None,
                )
            }
            Form::Migration {
                transition,
                draw,
                candidate,
            } => {
                require(
                    bounds.migration
                        && prefix.transition == Some(transition)
                        && prefix.improvement.is_none()
                        && prefix.registrations.is_empty(),
                    "sibling migration form",
                )?;
                (ComparisonShape::migration(), None, Some((draw, candidate)))
            }
            Form::SafetyMigration {
                transition,
                draw,
                candidate,
            } => {
                require(
                    bounds.migration
                        && prefix.transition == Some(transition)
                        && prefix.improvement.is_none()
                        && prefix.registrations.is_empty(),
                    "sibling migration form",
                )?;
                (
                    ComparisonShape::safety_rows(rules.order.safety_rows(), true, 0)?,
                    None,
                    Some((draw, candidate)),
                )
            }
        };
        shape.check_counts(header.item_count, VarU64::decode(&mut rows)?.0)?;
        let (mut min, mut max) = match shape.safety_policy() {
            Some(policy) => super::row::safety_pair_bytes(policy),
            None => super::row::stored_pair_bytes(&QUOTAS),
        };
        if let Some(schedule) = schedule {
            min += 49 * u128::from(schedule.rows() - crate::shape::STORED_ROWS);
            max += schedule
                .bands()
                .iter()
                .map(|band| u128::from(band.quota()) * (43 + 1024 * u128::from(band.factor())))
                .sum::<u128>();
        }
        let pairs = u128::from(shape.comparisons());
        // BlockBody 8 ends with its coverage option after the rows.
        let (tail_min, tail_max) = super::page::trailer_bounds(version);
        require(
            (min * pairs + tail_min..=max * pairs + tail_max).contains(&(rows.remaining() as u128)),
            "sibling item span",
        )?;
        Ok(Self {
            prefix,
            raw,
            rows: rows.remaining_bytes(),
            shape,
            schedule,
            migration,
            limits: bounds.live,
            version,
        })
    }

    pub fn authenticate(
        self,
        filing: &Target,
        envelope: HeaderEnvelope,
        raw_header: &[u8],
        backing: Backing<'_>,
        lookup: impl FnMut(&Hash) -> Option<&'wire [u8]>,
    ) -> Result<Authenticated<'wire>> {
        let header = envelope.fields();
        body::check_sibling_transactions(&self.prefix.txs, header, backing.net)?;
        let tips = self.prefix.txs.iter().map(|tx| tx.tip).collect::<Vec<_>>();
        // The authenticated body selects a standalone repair, whose exposure
        // has no improvement subsidy (16 Edit and repair acceptance).
        let repair = self.prefix.improvement.as_ref().is_some_and(|u| u.repair);
        let score = filing.verify_score(
            backing.ledger,
            backing.net,
            &envelope,
            raw_header,
            backing.terms,
            &tips,
            repair,
        )?;
        let claim = self.check_rows(header, backing.model, filing.index())?;
        claim.check_commitment(filing, header)?;
        let parts = self.check_paged_package(header, claim.page.as_ref(), lookup)?;
        Ok(Authenticated {
            header: envelope,
            prefix: self.prefix,
            tips,
            score,
            claim,
            parts,
        })
    }

    /// Scan all wide rows and commit their exact bytes through the claimed
    /// endpoint chain. The scan has no score, history, or model replay callback.
    pub fn check_rows(
        &self,
        header: &BlockHeader,
        parent_model: Hash,
        index: u64,
    ) -> Result<ClaimedRow<'wire>> {
        self.shape.locate(index)?;
        let improvement = self.prefix.improvement.as_ref();
        let draw = match self.migration {
            Some((draw, _)) => draw,
            None => improvement.expect("framed regular sibling").draw,
        };
        let mut previous = parent_model;
        let mut prefix = [0; 98];
        let result_version = if self.shape.is_safety() {
            nacre_codec::exam::SAFETY_RESULT_VERSION
        } else {
            3
        };
        prefix[..2].copy_from_slice(&result_version.to_le_bytes());
        prefix[2..34].copy_from_slice(&draw);
        let mut rows = Reader::new(self.rows);
        let mut claimed = None;
        let mut error = None;
        let root = merkle_root_iter((0..self.shape.item_count()).map_while(|offset| {
            let mut read = || -> Result<Hash> {
                let (comparison, position) = self.shape.locate(offset)?;
                if position == 0 {
                    let after = match self.migration {
                        Some((_, candidate)) => candidate,
                        None => {
                            improvement.expect("framed regular sibling").edits
                                [(comparison - 1) as usize]
                                .after
                        }
                    };
                    prefix[34..66].copy_from_slice(&previous);
                    prefix[66..].copy_from_slice(&after);
                    previous = after;
                }
                let row = read_row(
                    &mut rows,
                    self.schedule,
                    self.shape.safety_policy(),
                    comparison,
                    position,
                )?;
                let mut digest = Hasher::new(HashContext::ExamResult);
                digest.update(&prefix);
                digest.update(row);
                let result = digest.finalize();
                if offset == index {
                    claimed = Some(ClaimedRow {
                        raw: row,
                        result,
                        page: None,
                    });
                }
                Ok(result)
            };
            match read() {
                Ok(id) => Some(id),
                Err(failure) => {
                    error = Some(failure);
                    None
                }
            }
        }));
        if let Some(error) = error {
            return Err(error);
        }
        let page = super::page::check_trailer(
            self.version,
            rows.remaining_bytes(),
            std::io::empty(),
            0,
            "sibling trailing row bytes",
        )?;
        require(root == header.item_root, "sibling item root")?;
        let mut claimed = claimed.ok_or(Failure::Invalid("filing row"))?;
        claimed.page = page;
        Ok(claimed)
    }

    /// Read only the payload occurrences named by the body, once the caller
    /// has checked transaction roots, tips and backed liability.
    pub fn check_package(
        &self,
        header: &BlockHeader,
        lookup: impl FnMut(&Hash) -> Option<&'wire [u8]>,
    ) -> Result<u64> {
        self.check_paged_package(header, None, lookup)
    }

    /// [`Self::check_package`] for a body that lists `page` after its rows:
    /// the supplement, carried under the page model, follows the payloads in
    /// the package length, its allowance and the ordered part root. Only the
    /// part root authenticates a supplement copy, so a copy of another
    /// length or a different root waits for a clean copy.
    pub fn check_paged_package(
        &self,
        header: &BlockHeader,
        page: Option<&Page>,
        mut lookup: impl FnMut(&Hash) -> Option<&'wire [u8]>,
    ) -> Result<u64> {
        let supplement = page
            .map(|page| {
                let raw = lookup(&page.model).ok_or(Failure::Pending)?;
                if raw.len() as u64 != page.supplement_bytes()? {
                    return Err(Failure::Pending);
                }
                Ok(raw)
            })
            .transpose()?;
        let openings = self
            .prefix
            .improvement
            .iter()
            .flat_map(|u| &u.edits)
            .map(|edit| &edit.opening);
        match PackageStream::check_sibling(
            self.raw,
            header,
            true,
            openings,
            |id| lookup(id),
            supplement,
            self.limits,
        ) {
            Err(Failure::Invalid("package parts root")) if supplement.is_some() => {
                Err(Failure::Pending)
            }
            checked => checked,
        }
    }
}

fn read_row<'wire>(
    rows: &mut Reader<'wire>,
    schedule: Option<&Schedule>,
    // The founding Pool policy of a founding comparison.
    safety: Option<u16>,
    comparison: u64,
    position: u64,
) -> Result<&'wire [u8]> {
    let start = rows.remaining_bytes();
    require(
        u64::decode(rows)? == comparison && u64::decode(rows)? == position,
        "sibling item order",
    )?;
    let kind = u8::decode(rows)?;
    let ordinal = u32::decode(rows)?;
    let (quotas, stored) = match safety {
        Some(policy) => (
            nacre_codec::exam::quotas(policy),
            nacre_codec::exam::stored_rows(policy) as u64,
        ),
        None => (&QUOTAS, crate::shape::STORED_ROWS),
    };
    let cap = if position < stored {
        let mut end = 0;
        let expected = quotas
            .iter()
            .position(|&quota| {
                end += u64::from(quota);
                position < end
            })
            .expect("stored quotas cover the draw");
        require(usize::from(kind) == expected, "sibling stored kind")?;
        if kind >= 17 { 64 } else { 0 }
    } else if let Some(policy) = safety {
        // The founding safety rows follow the stored quotas in order.
        require(
            u64::from(ordinal) == position - stored
                && position < nacre_codec::exam::rows(policy) as u64
                && kind == nacre_exam::safety::KIND,
            "sibling safety location",
        )?;
        64
    } else {
        let bands = schedule.expect("generated position has a schedule").bands();
        let band = bands[bands.partition_point(|band| band.first() <= position) - 1];
        require(
            kind == 25 && u64::from(ordinal) == position - band.first(),
            "sibling outcome location",
        )?;
        band.output_ids()
    };
    let checks = match kind {
        9 | 15 => 1,
        16 => 2,
        _ => 0,
    };
    for _ in 0..2 {
        rows.take(8)?;
        require(
            VarU64::decode(rows)?.0 == checks,
            "sibling item check count",
        )?;
        rows.take(checks as usize * 8)?;
    }
    if cap != 0 {
        for _ in 0..2 {
            let count = VarU64::decode(rows)?.0;
            require(
                (1..=cap as u64).contains(&count),
                "sibling item history count",
            )?;
            rows.take(count as usize * 4)?;
        }
    }
    Ok(&start[..start.len() - rows.remaining()])
}
