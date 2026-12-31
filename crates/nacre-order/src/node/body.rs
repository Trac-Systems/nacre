//! Exact BlockBody grammar. No detached values are needed for framing.
use super::policy1::ranges::PackageRanges;
use super::*;
use crate::{BlockVersion, ComparisonShape};
use nacre_codec::{List, VarU64, impl_nbe_struct};
use nacre_edit::{Declaration, RegistrationDeclaration};
use nacre_ledger::{AuthorityContent, SignedTx};
use nacre_rules::{
    PLEDGED_VERSION, PledgedCore,
    admission::{
        CommitmentCore, PledgedCandidate, RegistrationCandidate, RegistrationStart,
        check_registration_groups_for,
    },
    capacity::{ScaledLimit, WireLimits},
    trials::{RevealCore, TrainingContext, TrainingVersion},
};
use std::{cell::Cell, io::Write};

pub(super) const PAIR_BYTES: u128 = 70_984;
pub(super) const PACKAGE_PART_BYTES: usize = 1_048_576;
// Fixed core, empty declaration, minimum counted authority and sponsor tag.
const MIN_REGISTRATION_BYTES: usize = 244 + 13 + 6 + 1;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Score {
    pub value: u64,
    pub checks: List<u64, 4>,
}
impl_nbe_struct!(Score{value:u64, checks:List<u64,4>});

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Item {
    pub comparison: u64,
    pub position: u16,
    pub kind: u8,
    pub ordinal: u32,
    pub baseline: Score,
    pub child: Score,
    pub histories: Option<[List<u32, 64>; 2]>,
}

/// Row framing. A regular body also checks the history domain. An 08 §6.5
/// sibling frames each row as the 05 kind at its position, checks its
/// counts and 1–64 IDs per history, and leaves the ID range to the disputed
/// row, which has its own semantics.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Rows {
    Full,
    Sibling,
}

/// The 05 kind of a stored position: the fixed quotas in kind order.
fn stored_kind(position: u16) -> u8 {
    let mut end = 0;
    nacre_exam::QUOTAS
        .iter()
        .position(|&quota| {
            end += quota;
            u32::from(position) < end
        })
        .expect("stored quotas cover the draw") as u8
}

impl Decode for Item {
    const MIN_ENCODED_LEN: usize = 33;

    fn decode(r: &mut Reader<'_>) -> std::result::Result<Self, nacre_codec::Error> {
        Self::read_row(r, Rows::Full)
    }
}

impl Item {
    fn read_row(r: &mut Reader<'_>, rows: Rows) -> std::result::Result<Self, nacre_codec::Error> {
        let comparison = u64::decode(r)?;
        let position = u16::decode(r)?;
        let kind = u8::decode(r)?;
        if kind > 24 {
            return Err(nacre_codec::Error::InvalidValue("item kind"));
        }
        let ordinal = u32::decode(r)?;
        let baseline = Score::decode(r)?;
        let child = Score::decode(r)?;
        let histories = if kind >= 17 {
            let lists = [List::decode(r)?, List::decode(r)?];
            if lists.iter().any(|ids: &List<u32, 64>| {
                ids.as_slice().is_empty()
                    || rows == Rows::Full
                        && ids
                            .as_slice()
                            .iter()
                            .any(|&id| id >= nacre_text::VOCAB_SIZE)
            }) {
                return Err(nacre_codec::Error::InvalidValue("generated history domain"));
            }
            Some(lists)
        } else {
            None
        };
        Ok(Self {
            comparison,
            position,
            kind,
            ordinal,
            baseline,
            child,
            histories,
        })
    }
}

impl Encode for Item {
    fn encode(&self, out: &mut Vec<u8>) {
        self.comparison.encode(out);
        self.position.encode(out);
        self.kind.encode(out);
        self.ordinal.encode(out);
        self.baseline.encode(out);
        self.child.encode(out);
        if (17..=24).contains(&self.kind) {
            let [before, after] = self.histories.as_ref().expect("generation item histories");
            before.encode(out);
            after.encode(out);
        }
    }
}

pub(super) struct Registration<'a> {
    pub raw: &'a [u8],
    pub core: &'a [u8],
    /// The common commitment fields. A Commitment 8 record fills them
    /// from its pledged core.
    pub parsed: CommitmentCore<'a>,
    pub declaration: RegistrationDeclaration<'a>,
    pub authority: &'a [u8],
    pub sponsor: Option<&'a [u8]>,
    /// The Commitment 8 core and its separate safety-pledge authority,
    /// boxed so the intake's per-record working set stays unchanged.
    pub pledge: Option<Box<Pledged<'a>>>,
}

/// The pledged parts of a Commitment 8 record.
pub(super) struct Pledged<'a> {
    pub core: PledgedCore<'a>,
    pub risk: &'a [u8],
}

/// The training context at the head of a Commitment 8 record.
pub(super) fn pledged_context(signed: &[u8]) -> Result<TrainingContext> {
    let mut r = Reader::new(signed);
    crate::require_version(&mut r, PLEDGED_VERSION)?;
    let net = (u32::decode(&mut r)?, u32::decode(&mut r)?);
    require(net.0 != 0, "training network")?;
    Ok(TrainingContext {
        net,
        anchor: Hash::decode(&mut r)?,
        start: u64::decode(&mut r)?,
        trial: u64::decode(&mut r)?,
    })
}

pub(super) struct Accepted<'a> {
    pub core: &'a [u8],
    pub opening: RevealCore,
    pub authority: &'a [u8],
    pub quality: i64,
    pub credit: u64,
    pub gain: u64,
    pub after: Hash,
}

pub(super) struct Improvement<'a> {
    pub trial: crate::TrialProof,
    pub view: Hash,
    pub draw: Hash,
    pub root: Hash,
    pub edits: Vec<Accepted<'a>>,
    pub wire_len: usize,
    /// Listed as the BlockBody 8 `repair` alternative: one standalone
    /// repair opening signed with `repair_only=true` (16 Edit and repair
    /// acceptance).
    pub repair: bool,
}

pub(super) struct Body<'a> {
    pub registrations: Vec<Registration<'a>>,
    pub txs: Vec<SignedTx<'a>>,
    pub transition: Option<Hash>,
    pub improvement: Option<Improvement<'a>>,
    pub items: Vec<Item>,
    pub item_wire_len: usize,
    /// The optional BlockBody 8 coverage page.
    pub coverage: Option<super::coverage::Page>,
}

pub(super) struct BodyPrefix<'a> {
    pub registrations: Vec<Registration<'a>>,
    pub txs: Vec<SignedTx<'a>>,
    pub transition: Option<Hash>,
    pub improvement: Option<Improvement<'a>>,
    /// The coverage page read after the rows of a BlockBody 8.
    pub coverage: Option<super::coverage::Page>,
}

fn count(r: &mut Reader<'_>, max: u64, min: usize) -> Result<usize> {
    let n = VarU64::decode(r)?.0;
    require(
        n <= max && u128::from(n) * min as u128 <= r.remaining() as u128,
        "body count",
    )?;
    Ok(n as usize)
}

fn auth<'a>(r: &mut Reader<'a>, rules: &Rules) -> Result<&'a [u8]> {
    let n = count(r, rules.order.get("AuthorityBytes"), 1)?;
    let content = r.take(n)?;
    AuthorityContent::check_training_framing(content, rules.terms.authority_policy().caps)?;
    Ok(content)
}

impl<'a> Registration<'a> {
    pub(super) fn read(
        input: &mut Reader<'a>,
        params: &Rules,
        starts: &BTreeMap<u64, RegistrationStart>,
    ) -> Result<Self> {
        Self::read_for(input, params, starts, TrainingVersion::Prepared)
    }

    fn read_for(
        input: &mut Reader<'a>,
        params: &Rules,
        starts: &BTreeMap<u64, RegistrationStart>,
        version: TrainingVersion,
    ) -> Result<Self> {
        let bytes = input.remaining_bytes();
        let mut head = Reader::new(bytes);
        let context = nacre_rules::trials::decode_context_for(&mut head, version)?;
        let start = starts
            .get(&context.start)
            .ok_or(Failure::Invalid("registration start"))?;
        Self::read_with_frozen(input, params, start.frozen, version)
    }

    fn read_with_frozen(
        input: &mut Reader<'a>,
        params: &Rules,
        frozen: nacre_rules::capacity::Exponents,
        version: TrainingVersion,
    ) -> Result<Self> {
        let bytes = input.remaining_bytes();
        let size = (bytes.len() as u128).min(
            ScaledLimit::new(params.registrations.record_bytes, frozen.registration).charge_limit(),
        ) as usize;
        let mut r = Reader::new(&bytes[..size]);
        let mut declaration = None;
        let limits = params.scaled_limits(frozen);
        let parsed = CommitmentCore::decode_prefix_for(&mut r, version, |r| -> Result<()> {
            declaration = Some(Declaration::decode_registration_from(r, &limits)?);
            Ok(())
        })?;
        let core = &bytes[..size - r.remaining()];
        let authority = auth(&mut r, params)?;
        let sponsor = if bool::decode(&mut r)? {
            Some(auth(&mut r, params)?)
        } else {
            None
        };
        let raw = input.take(size - r.remaining())?;
        Ok(Self {
            raw,
            core,
            parsed,
            declaration: declaration.expect("decoded declaration"),
            authority,
            sponsor,
            pledge: None,
        })
    }

    /// One Commitment 8 record of the founding profile under its start's
    /// frozen limits: the pledged core, author authority, optional sponsor
    /// and the author's separate safety-pledge authority.
    pub(super) fn read_pledged(
        input: &mut Reader<'a>,
        params: &Rules,
        starts: &BTreeMap<u64, RegistrationStart>,
    ) -> Result<Self> {
        let context = pledged_context(input.remaining_bytes())?;
        let start = starts
            .get(&context.start)
            .ok_or(Failure::Invalid("registration start"))?;
        Self::read_pledged_with_frozen(input, params, start.frozen)
    }

    fn read_pledged_with_frozen(
        input: &mut Reader<'a>,
        params: &Rules,
        frozen: nacre_rules::capacity::Exponents,
    ) -> Result<Self> {
        let bytes = input.remaining_bytes();
        let size = (bytes.len() as u128).min(
            ScaledLimit::new(params.registrations.record_bytes, frozen.registration).charge_limit(),
        ) as usize;
        let mut r = Reader::new(&bytes[..size]);
        let mut declaration = None;
        let limits = params.scaled_limits(frozen);
        let pledged = PledgedCore::decode_prefix(&mut r, |r| -> Result<()> {
            declaration = Some(Declaration::decode_registration_from(r, &limits)?);
            Ok(())
        })?;
        let core = &bytes[..size - r.remaining()];
        let authority = auth(&mut r, params)?;
        let sponsor = if bool::decode(&mut r)? {
            Some(auth(&mut r, params)?)
        } else {
            None
        };
        let risk = auth(&mut r, params)?;
        let raw = input.take(size - r.remaining())?;
        Ok(Self {
            raw,
            core,
            parsed: CommitmentCore {
                context: pledged.context,
                rules: pledged.rules,
                pool: pledged.pool,
                author: pledged.author,
                payer: pledged.payer,
                hidden: pledged.hidden,
                bounty: pledged.bounty,
                expected: pledged.expected,
                declaration: pledged.declaration,
                fee: pledged.fee,
                stamp: pledged.stamp,
            },
            declaration: declaration.expect("decoded declaration"),
            authority,
            sponsor,
            pledge: Some(Box::new(Pledged {
                core: pledged,
                risk,
            })),
        })
    }

    pub fn candidate(&self) -> RegistrationCandidate<'a> {
        RegistrationCandidate {
            signed: self.raw,
            core: self.parsed,
            uses: self.declaration.uses.len() as u128,
            structural: !self.declaration.changes.is_empty(),
        }
    }

    /// The enrollment candidate of a Commitment 8 record.
    pub fn pledged_candidate(&self) -> Option<PledgedCandidate<'a>> {
        Some(PledgedCandidate {
            signed: self.raw,
            core: self.pledge.as_ref()?.core,
            uses: self.declaration.uses.len() as u128,
            structural: !self.declaration.changes.is_empty(),
        })
    }
}

/// Decode the authenticated portions needed for cold sizing. The exponent
/// bound permits framing historical registrations before branch replay
/// reestablishes their exact limits.
pub(super) fn capacity_body<'a>(
    raw: &'a [u8],
    header: &BlockHeader,
    rules: &Rules,
    bound: nacre_rules::capacity::Exponents,
) -> Result<(Vec<SignedTx<'a>>, Option<Improvement<'a>>)> {
    header.verify_body_id(raw).map_err(|_| Failure::Pending)?;
    let mut r = Reader::new(raw);
    let version = unscheduled_version(rules);
    crate::require_version(&mut r, version as u16)?;
    for _ in 0..count(&mut r, u64::MAX, MIN_REGISTRATION_BYTES)? {
        if version == BlockVersion::Founding {
            Registration::read_pledged_with_frozen(&mut r, rules, bound)?;
        } else {
            Registration::read_with_frozen(&mut r, rules, bound, TrainingVersion::Prepared)?;
        }
    }
    let tx_count = count(&mut r, rules.order.get("BlockTx"), 1)?;
    require(tx_count == header.tx_count as usize, "tx count")?;
    let mut txs = Vec::new();
    let mut attempts = nacre_rules::trials::ExamAttempts::default();
    for _ in 0..tx_count {
        txs.push(SignedTx::read_with_exam_attempts(
            &mut r,
            rules.terms.authority_policy(),
            &mut attempts,
        )?);
    }
    Option::<Hash>::decode(&mut r)?;
    let improvement = if bool::decode(&mut r)? {
        Some(Improvement::read(
            &mut r,
            rules,
            edit_bound(rules, header.item_count),
            TrainingVersion::Prepared,
        )?)
    } else {
        None
    };
    Ok((txs, improvement))
}

impl<'a> Accepted<'a> {
    fn read(r: &mut Reader<'a>, rules: &Rules, version: TrainingVersion) -> Result<Self> {
        let before = r.remaining_bytes();
        // The founding profile opens Commitment 8 records with Reveal 8.
        let opening = if rules.terms.authority_policy().safety {
            RevealCore::decode_pledged(r)?
        } else {
            RevealCore::decode_for(r, version)?
        };
        let core = &before[..before.len() - r.remaining()];
        let authority = auth(r, rules)?;
        require(
            before.len() - r.remaining() <= rules.order.get("RevealBytes") as usize,
            "reveal size",
        )?;
        Ok(Self {
            core,
            opening,
            authority,
            quality: i64::decode(r)?,
            credit: u64::decode(r)?,
            gain: u64::decode(r)?,
            after: Hash::decode(r)?,
        })
    }
}

impl<'a> Improvement<'a> {
    fn read(
        r: &mut Reader<'a>,
        rules: &Rules,
        max_edits: u64,
        version: TrainingVersion,
    ) -> Result<Self> {
        let before = r.remaining();
        let anchor = Hash::decode(r)?;
        let start = u64::decode(r)?;
        let trial = u64::decode(r)?;
        let draw_height = u64::decode(r)?;
        let draw_block = Hash::decode(r)?;
        let seed = Hash::decode(r)?;
        let view = Hash::decode(r)?;
        let draw = Hash::decode(r)?;
        let delay = crate::DelayProof::decode_count(r, Some(rules.order.get("Segments")))?;
        let root = Hash::decode(r)?;
        let n = count(r, max_edits, RevealCore::BYTES + 57)?;
        require(n > 0, "empty improvement")?;
        let edits = (0..n)
            .map(|_| Accepted::read(r, rules, version))
            .collect::<Result<_>>()?;
        Ok(Self {
            trial: crate::TrialProof {
                anchor,
                start,
                trial,
                draw_height,
                draw_block,
                seed,
                delay,
            },
            view,
            draw,
            root,
            edits,
            wire_len: before - r.remaining(),
            repair: false,
        })
    }
}

/// Visit transactions for local sizing without running settlement or drawing
/// the exam. A future parent's registration limits may not be known yet.
pub(super) fn capacity_actions(
    raw: &[u8],
    header: &BlockHeader,
    rules: &Rules,
    starts: &BTreeMap<u64, RegistrationStart>,
    mut visit: impl FnMut(&SignedTx<'_>),
) -> Option<()> {
    if header.tx_count == 0 {
        return Some(());
    }
    let mut r = Reader::new(raw);
    let version = unscheduled_version(rules);
    crate::require_version(&mut r, version as u16).ok()?;
    let registrations = count(&mut r, u64::MAX, MIN_REGISTRATION_BYTES).ok()?;
    for _ in 0..registrations {
        if version == BlockVersion::Founding {
            Registration::read_pledged(&mut r, rules, starts).ok()?;
        } else {
            Registration::read(&mut r, rules, starts).ok()?;
        }
    }
    let transactions = count(&mut r, rules.order.get("BlockTx"), 1).ok()?;
    if transactions != header.tx_count as usize {
        return None;
    }
    let policy = rules.terms.authority_policy();
    let mut attempts = nacre_rules::trials::ExamAttempts::default();
    for _ in 0..transactions {
        let tx = SignedTx::read_with_exam_attempts(&mut r, policy, &mut attempts).ok()?;
        visit(&tx);
    }
    Some(())
}

/// The record version of a body without an answer schedule: BlockBody 8
/// under the founding rules, otherwise BlockBody 6.
/// At most one accepted edit per comparison of the rules' width: the
/// founding Pool policy's (1008 or 1552 rows) for a BlockBody 8.
fn edit_bound(rules: &Rules, item_count: u64) -> u64 {
    let rows = if unscheduled_version(rules) == BlockVersion::Founding {
        rules.order.safety_rows()
    } else {
        crate::wire::ROWS_PER_COMPARISON
    };
    item_count / rows
}

#[cfg(test)]
#[test]
fn capacity_edit_bound_follows_the_founding_pool_policy() {
    use nacre_rules::{ParameterTable, SafetyMoney};
    let money = SafetyMoney::default();
    let production = Rules::new(&ParameterTable::founding(money).unwrap()).unwrap();
    let tiny = Rules::new(&ParameterTable::founding_tiny(money).unwrap()).unwrap();
    let prepared = Rules::new(&ParameterTable::private_tiny()).unwrap();
    // One production edit is one 1008-row comparison.
    for (rules, rows) in [(&production, 1008), (&tiny, 1552), (&prepared, 1544)] {
        for edits in [1, 2, 7] {
            assert_eq!(edit_bound(rules, edits * rows), edits);
        }
        assert_eq!(edit_bound(rules, rows - 1), 0);
    }
}

pub(super) fn unscheduled_version(rules: &Rules) -> BlockVersion {
    if rules.order.is_founding() {
        BlockVersion::Founding
    } else {
        BlockVersion::Prepared
    }
}

/// The BlockBody 8 option tag of `repair` after the improvement option.
fn founding_repair(r: &mut Reader<'_>) -> Result<bool> {
    match u8::decode(r)? {
        0 => Ok(false),
        1 => Ok(true),
        tag => Err(nacre_codec::Error::InvalidOptionTag(tag).into()),
    }
}

/// The optional coverage page that ends a BlockBody 8, embedded without a
/// version (16 Blocks and signatures).
fn founding_coverage(r: &mut Reader<'_>) -> Result<Option<super::coverage::Page>> {
    match u8::decode(r)? {
        0 => Ok(None),
        1 => Ok(Some(super::coverage::Page::decode(r)?)),
        tag => Err(nacre_codec::Error::InvalidOptionTag(tag).into()),
    }
}

pub(super) fn check_package_length(raw: &[u8], header: &BlockHeader, detached: u128) -> Result<()> {
    require(
        raw.len() as u128 + detached == u128::from(header.package_bytes),
        "package length",
    )
}

impl<'a> BodyPrefix<'a> {
    pub(super) fn into_body(self, items: Vec<Item>, item_wire_len: usize) -> Body<'a> {
        Body {
            registrations: self.registrations,
            txs: self.txs,
            transition: self.transition,
            improvement: self.improvement,
            items,
            item_wire_len,
            coverage: self.coverage,
        }
    }

    /// Decode the fields before the final item list under the selected grammar.
    pub(super) fn read(
        raw: &'a [u8],
        header: &BlockHeader,
        rules: &Rules,
        starts: &BTreeMap<u64, RegistrationStart>,
        bounds: &BodyBounds,
        version: BlockVersion,
    ) -> Result<(Self, Reader<'a>, u128)> {
        let t = &rules.order;
        let body = raw.len() as u128;
        let header_bytes = header.encoded_len() as u128;

        let mut r = Reader::new(raw);
        crate::require_version(&mut r, version as u16)?;
        let founding = version == BlockVersion::Founding;
        let version = match version {
            BlockVersion::Prepared => TrainingVersion::Prepared,
            BlockVersion::Active | BlockVersion::Founding => TrainingVersion::Active,
        };
        let max_registrations = starts.values().fold(0u128, |total, start| {
            total.saturating_add(
                ScaledLimit::new(rules.registrations.registrations, start.frozen.registration)
                    .charge_limit(),
            )
        });
        let n = count(
            &mut r,
            u64::try_from(max_registrations).unwrap_or(u64::MAX),
            MIN_REGISTRATION_BYTES,
        )?;
        let mut registrations = Vec::with_capacity(n);
        for _ in 0..n {
            registrations.push(if founding {
                Registration::read_pledged(&mut r, rules, starts)?
            } else {
                Registration::read_for(&mut r, rules, starts, version)?
            });
        }
        // Pledged enrollment checks its order and group limits itself.
        if !founding {
            let candidates: Vec<_> = registrations.iter().map(Registration::candidate).collect();
            check_registration_groups_for(
                rules.registrations,
                header.height,
                starts,
                &candidates,
                version,
            )
            .map_err(|_| Failure::Invalid("registration list"))?;
        }
        let n = count(&mut r, t.get("BlockTx"), 1)?;
        require(n == header.tx_count as usize, "tx count")?;
        let mut txs = Vec::new();
        let mut exam_attempts = nacre_rules::trials::ExamAttempts::default();
        for _ in 0..n {
            txs.push(SignedTx::read_with_exam_attempts(
                &mut r,
                rules.terms.authority_policy(),
                &mut exam_attempts,
            )?);
        }
        let transition = Option::<Hash>::decode(&mut r)?;
        let landing = |r: &mut Reader<'a>, max_edits| -> Result<(Improvement<'a>, u128)> {
            let landing = bounds.landing.ok_or(Failure::Invalid("no landing"))?;
            require(body <= landing.body, "landing body bytes")?;
            let improvement = Improvement::read(r, rules, max_edits, version)?;
            let detached = improvement
                .edits
                .iter()
                .map(|edit| u128::from(edit.opening.length))
                .sum::<u128>();
            require(
                detached <= landing.payload && body + detached + header_bytes <= landing.block,
                "landing package bytes",
            )?;
            Ok((improvement, detached))
        };
        let (mut improvement, mut detached) = if bool::decode(&mut r)? {
            let (improvement, detached) = landing(&mut r, bounds.max_edits)?;
            (Some(improvement), detached)
        } else {
            (None, 0)
        };
        // At most one of improvement and repair; a repair lists exactly one
        // opening.
        if founding && founding_repair(&mut r)? {
            require(improvement.is_none(), "improvement and repair")?;
            let (mut repair, bytes) = landing(&mut r, 1)?;
            repair.repair = true;
            (improvement, detached) = (Some(repair), bytes);
        }
        require(
            transition.is_none() || (improvement.is_none() && registrations.is_empty()),
            "transition training",
        )?;
        Ok((
            Self {
                registrations,
                txs,
                transition,
                improvement,
                coverage: None,
            },
            r,
            detached,
        ))
    }
}

impl<'a> Body<'a> {
    // Prepared-only fixture reader. Node paths read a stored block under its
    // checked version and settling rules.
    #[cfg(test)]
    pub fn read(
        raw: &'a [u8],
        header: &BlockHeader,
        rules: &Rules,
        starts: &BTreeMap<u64, RegistrationStart>,
        limits: WireLimits,
        max_edits: u64,
    ) -> Result<Self> {
        Self::read_with_bounds(
            raw,
            header,
            rules,
            starts,
            BodyBounds {
                live: limits,
                landing: Some(limits),
                max_edits,
                migration: header.gain == 0 && header.item_count != 0,
            },
        )
    }

    /// 08 §6.5 sibling: derive the form from the schedule and the rows,
    /// never from the unchecked gain.
    #[cfg(test)]
    pub fn read_sibling(
        raw: &'a [u8],
        header: &BlockHeader,
        rules: &Rules,
        starts: &BTreeMap<u64, RegistrationStart>,
        limits: WireLimits,
        max_edits: u64,
        transition: bool,
    ) -> Result<Self> {
        let bounds = BodyBounds {
            live: limits,
            landing: Some(limits),
            max_edits,
            migration: transition && header.item_count != 0,
        };
        Self::check_copy(raw, header, bounds.live, unscheduled_version(rules))?;
        Self::read_rows(raw, header, rules, starts, bounds, Rows::Sibling)
    }

    /// Authenticate a wrong body copy using the signed package root. The
    /// opening lengths establish the transport split before any row is read.
    pub(super) fn bad_sibling_body_copy(
        raw: &'a [u8],
        header: &BlockHeader,
        rules: &Rules,
        starts: &BTreeMap<u64, RegistrationStart>,
        bounds: &BodyBounds,
        version: BlockVersion,
        supplied: &BTreeMap<Hash, Vec<u8>>,
    ) -> Failure {
        match Self::authenticate_sibling_body_conflict(
            raw, header, rules, starts, bounds, version, supplied,
        ) {
            Ok(_) => Failure::Invalid("sibling body ID"),
            Err(error) => error,
        }
    }

    pub(super) fn authenticate_sibling_body_conflict(
        raw: &'a [u8],
        header: &BlockHeader,
        rules: &Rules,
        starts: &BTreeMap<u64, RegistrationStart>,
        bounds: &BodyBounds,
        version: BlockVersion,
        supplied: &BTreeMap<Hash, Vec<u8>>,
    ) -> Result<BodyPrefix<'a>> {
        if raw.len() as u128 > bounds.live.body {
            return Err(Failure::Pending);
        }
        let Ok((prefix, _, detached)) =
            BodyPrefix::read(raw, header, rules, starts, bounds, version)
        else {
            return Err(Failure::Pending);
        };
        if check_package_length(raw, header, detached).is_err() {
            return Err(Failure::Pending);
        }
        let openings = prefix
            .improvement
            .iter()
            .flat_map(|u| &u.edits)
            .map(|edit| &edit.opening);
        // The page after the rows of a wrong copy is unknown here, so a
        // page sibling's conflict waits for a clean copy.
        match PackageStream::check_sibling(
            raw,
            header,
            false,
            openings,
            |id| supplied.get(id).map(Vec::as_slice),
            None,
            bounds.live,
        ) {
            Err(Failure::Invalid("sibling body ID")) => Ok(prefix),
            Err(error) if error.is_callback_cause() || matches!(error, Failure::Unsupported) => {
                Err(error)
            }
            _ => Err(Failure::Pending),
        }
    }

    pub(super) fn check_copy(
        raw: &[u8],
        header: &BlockHeader,
        live: WireLimits,
        version: BlockVersion,
    ) -> Result<()> {
        Self::check_range_copy(raw, header, live, version)?;
        Self::check_archive_length(raw.len() as u64)
    }

    /// Authenticate a byte range that the caller already admitted locally.
    pub(super) fn check_range_copy(
        raw: &[u8],
        header: &BlockHeader,
        live: WireLimits,
        version: BlockVersion,
    ) -> Result<()> {
        if raw.len() as u128 > live.body {
            return Err(Failure::Pending);
        }
        header.verify_body_id(raw).map_err(|_| Failure::Pending)?;
        Self::check_wire_length(raw.len() as u64, header, live, version)
    }

    pub(super) fn check_copy_length(
        length: u64,
        header: &BlockHeader,
        live: WireLimits,
        version: BlockVersion,
    ) -> Result<()> {
        Self::check_wire_length(length, header, live, version)?;
        Self::check_archive_length(length)
    }

    /// Preflight the committed package against the live limits before the
    /// body's coverage option is decoded: a body of `version` may list a
    /// page whose supplement adds one live PayloadBudget to BlockBytes.
    pub(super) fn check_wire_length(
        length: u64,
        header: &BlockHeader,
        live: WireLimits,
        version: BlockVersion,
    ) -> Result<()> {
        require(length <= header.package_bytes, "package length")?;
        require(
            u128::from(header.package_bytes) + header.encoded_len() as u128
                <= PackageLimits::preflight(live, version).block(true),
            "block bytes",
        )
    }

    fn check_archive_length(length: u64) -> Result<()> {
        if length > archive::BLOCK_BYTES {
            return Err(Failure::StagingCapacity("body bytes"));
        }
        Ok(())
    }

    pub fn read_with_bounds(
        raw: &'a [u8],
        header: &BlockHeader,
        rules: &Rules,
        starts: &BTreeMap<u64, RegistrationStart>,
        bounds: BodyBounds,
    ) -> Result<Self> {
        Self::check_copy(raw, header, bounds.live, unscheduled_version(rules))?;
        Self::read_framed(raw, header, rules, starts, bounds)
    }

    /// Decode a copy whose commitment and length have already been checked.
    pub(super) fn read_framed(
        raw: &'a [u8],
        header: &BlockHeader,
        rules: &Rules,
        starts: &BTreeMap<u64, RegistrationStart>,
        bounds: BodyBounds,
    ) -> Result<Self> {
        Self::read_rows(raw, header, rules, starts, bounds, Rows::Full)
    }

    /// [`Self::read_framed`] under the given row framing.
    pub(super) fn read_rows(
        raw: &'a [u8],
        header: &BlockHeader,
        rules: &Rules,
        starts: &BTreeMap<u64, RegistrationStart>,
        bounds: BodyBounds,
        rows: Rows,
    ) -> Result<Self> {
        let mut items = Vec::new();
        let (prefix, item_wire_len) =
            Self::scan_rows(raw, header, rules, starts, bounds, rows, |item| {
                items.try_reserve(1).map_err(|_| Failure::Pending)?;
                items.push(item);
                Ok(())
            })?;
        Ok(prefix.into_body(items, item_wire_len))
    }

    /// Scan a prepared body whose owner and length have already been checked.
    /// Package-only callers can validate all rows without retaining them.
    pub(super) fn scan_framed(
        raw: &'a [u8],
        header: &BlockHeader,
        rules: &Rules,
        starts: &BTreeMap<u64, RegistrationStart>,
        bounds: BodyBounds,
        visit: impl FnMut(Item) -> Result<()>,
    ) -> Result<(BodyPrefix<'a>, usize)> {
        Self::scan_rows(raw, header, rules, starts, bounds, Rows::Full, visit)
    }

    fn scan_rows(
        raw: &'a [u8],
        header: &BlockHeader,
        rules: &Rules,
        starts: &BTreeMap<u64, RegistrationStart>,
        bounds: BodyBounds,
        rows: Rows,
        mut visit: impl FnMut(Item) -> Result<()>,
    ) -> Result<(BodyPrefix<'a>, usize)> {
        let version = unscheduled_version(rules);
        let (prefix, mut r, detached) =
            BodyPrefix::read(raw, header, rules, starts, &bounds, version)?;
        let safety = rules.terms.safety().is_some();
        let shape = if safety {
            ComparisonShape::safety_rows(
                rules.order.safety_rows(),
                bounds.migration,
                prefix
                    .improvement
                    .as_ref()
                    .map_or(0, |u| u.edits.len() as u64),
            )?
        } else if let Some(improvement) = &prefix.improvement {
            ComparisonShape::regular(BlockVersion::Prepared, None, improvement.edits.len() as u64)?
        } else if bounds.migration {
            ComparisonShape::migration()
        } else {
            ComparisonShape::ordinary()
        };
        require(
            header.item_count == shape.item_count(),
            if bounds.migration {
                "migration row count"
            } else {
                "item count"
            },
        )?;
        require(
            !bounds.migration || prefix.transition.is_some(),
            "missing migration transition",
        )?;
        // A BlockBody 8 page adds its supplement after the payloads; the
        // exact length is checked once the page is read.
        if version == BlockVersion::Founding {
            require(
                raw.len() as u128 + detached <= u128::from(header.package_bytes),
                "package length",
            )?;
        } else {
            check_package_length(raw, header, detached)?;
        }
        let items_start = r.remaining();
        let n = VarU64::decode(&mut r)?.0;
        let (min_row, pair_bytes) = if safety {
            (
                nacre_codec::exam::SafetyItem::MIN_ENCODED_LEN,
                nacre_codec::exam::SAFETY_PAIR_BYTES as u128,
            )
        } else {
            (Item::MIN_ENCODED_LEN, PAIR_BYTES)
        };
        require(
            n <= header.item_count && u128::from(n) * min_row as u128 <= r.remaining() as u128,
            "body count",
        )?;
        // BlockBody 8 ends with the coverage option after the rows.
        let coverage_tag = if version == BlockVersion::Founding {
            1 + super::coverage::PAGE_BYTES as u128
        } else {
            0
        };
        require(
            shape.check_counts(header.item_count, n).is_ok()
                && r.remaining() as u128
                    <= u128::from(shape.comparisons()) * pair_bytes + coverage_tag,
            "item count/length",
        )?;
        for pair in 0..shape.comparisons() {
            let (comparison, _) = shape.locate(pair * shape.rows_per_comparison())?;
            let before = r.remaining();
            for position in 0..shape.rows_per_comparison() as u16 {
                let item = if safety {
                    Item::from_safety(nacre_codec::exam::SafetyItem::decode(&mut r)?)?
                } else {
                    Item::read_row(&mut r, rows)?
                };
                // 08 §6.5 step 1: a sibling's counts follow the 05 kind at
                // the position, never the supplied tag. A regular body
                // checks every tag against its draw.
                require(
                    item.comparison == comparison
                        && item.position == position
                        && (safety || rows == Rows::Full || item.kind == stored_kind(position))
                        && item.baseline.checks.as_slice().len() == item.check_count()
                        && item.child.checks.as_slice().len() == item.check_count(),
                    "item order or check count",
                )?;
                visit(item)?;
            }
            require(
                (before - r.remaining()) as u128 <= pair_bytes,
                "pair length",
            )?;
        }
        let item_wire_len = items_start - r.remaining();
        let mut prefix = prefix;
        if version == BlockVersion::Founding {
            prefix.coverage = founding_coverage(&mut r)?;
            let supplement = prefix
                .coverage
                .as_ref()
                .map_or(Ok(0), super::coverage::Page::supplement_bytes)?;
            check_package_length(raw, header, detached + u128::from(supplement))?;
            // With the option decoded, the preflight allowance becomes the
            // exact total: the supplement within its own live PayloadBudget
            // and BlockBytes extended only for a listed page.
            let edits = if prefix.improvement.is_some() {
                bounds.landing.ok_or(Failure::Invalid("no landing"))?
            } else {
                bounds.live
            };
            let limits = PackageLimits::new(edits, bounds.live);
            require(
                u128::from(supplement) <= limits.page,
                "page supplement budget",
            )?;
            require(
                u128::from(header.package_bytes) + header.encoded_len() as u128
                    <= limits.block(prefix.coverage.is_some()),
                "block bytes",
            )?;
        }
        require(r.remaining() == 0, "body trailing bytes")?;
        Ok((prefix, item_wire_len))
    }

    pub fn check_package(
        &self,
        input: &BlockInput,
        header: &BlockHeader,
        limits: impl Into<PackageLimits>,
    ) -> Result<u64> {
        super::package::check_parts(
            input,
            header,
            limits.into(),
            self.improvement.as_ref(),
            self.coverage.as_ref(),
        )
    }

    pub(super) fn check_sibling_package(
        &self,
        input: &BlockInput,
        header: &BlockHeader,
        limits: WireLimits,
    ) -> Result<()> {
        let openings = self
            .improvement
            .iter()
            .flat_map(|u| &u.edits)
            .map(|edit| &edit.opening);
        // A BlockBody 8 page's supplement is carried under its target model.
        let supplement = self
            .coverage
            .map(|page| input.payloads.get(&page.model).ok_or(Failure::Pending))
            .transpose()?;
        PackageStream::check_sibling(
            &input.body,
            header,
            true,
            openings,
            |id| input.payloads.get(id).map(Vec::as_slice),
            supplement.map(Vec::as_slice),
            limits,
        )
        .map(|_| ())
    }

    pub fn check_sibling_transactions(&self, header: &BlockHeader, net: Net) -> Result<()> {
        check_sibling_transactions(&self.txs, header, net)
    }
}

pub(super) fn check_sibling_transactions(
    txs: &[SignedTx<'_>],
    header: &BlockHeader,
    net: Net,
) -> Result<()> {
    let mut ids = Vec::with_capacity(txs.len());
    let mut witnesses = Vec::with_capacity(txs.len());
    let mut seen = BTreeSet::new();
    let mut previous = None;
    let mut attempts = nacre_rules::trials::ExamAttempts::default();
    let max = nacre_ledger::EXAM_POSTS as u64;
    let unit = nacre_ledger::EXAM_POST_BYTES as u64;
    for (i, tx) in txs.iter().enumerate() {
        let frame = tx.sibling_frame(net, header.height)?;
        let order = (frame.sender, frame.lane, frame.nonce, frame.id);
        require(seen.insert(frame.id), "duplicate sibling transaction")?;
        if tx.tags() == [55] {
            require(i == 0, "sibling filing order")?;
        } else {
            require(
                previous.is_none_or(|last| last < order),
                "sibling transaction order",
            )?;
            previous = Some(order);
        }
        if let Some((tag, bytes)) = frame.exam {
            attempts = attempts
                .include(tag, bytes, max, unit, max * unit)
                .map_err(|_| Failure::Invalid("sibling exam attempts"))?;
        }
        ids.push(frame.id);
        witnesses.push(frame.witness);
    }
    require(
        nacre_codec::merkle_root(&ids) == header.tx_root
            && nacre_codec::merkle_root(&witnesses) == header.witness_root,
        "sibling transaction roots",
    )
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct PackageSummary {
    pub bytes: u64,
    pub parts: u64,
    pub root: Hash,
}

pub(super) struct PackageStream<'a> {
    ranges: PackageRanges<'a>,
    bad_payload: bool,
}

impl<'a> PackageStream<'a> {
    /// The caller supplies the framed body and the openings in acceptance order.
    /// A producer may omit the header's package length and root.
    pub(super) fn new<'opening>(
        body: &'a [u8],
        openings: impl Iterator<Item = &'opening RevealCore> + Clone,
        lookup: impl FnMut(&Hash) -> Option<&'a [u8]>,
        limits: WireLimits,
        header_bytes: usize,
        expected_bytes: Option<u64>,
    ) -> Result<Self> {
        Self::with_supplement(
            body,
            openings,
            lookup,
            None,
            limits.into(),
            header_bytes,
            expected_bytes,
        )
    }

    /// [`Self::new`] with the supplement of a BlockBody 8 coverage page
    /// after the payloads. The supplement has its own live PayloadBudget,
    /// added to the block allowance (16 Coverage and availability).
    pub(super) fn with_supplement<'opening>(
        body: &'a [u8],
        openings: impl Iterator<Item = &'opening RevealCore> + Clone,
        lookup: impl FnMut(&Hash) -> Option<&'a [u8]>,
        supplement: Option<&'a [u8]>,
        limits: PackageLimits,
        header_bytes: usize,
        expected_bytes: Option<u64>,
    ) -> Result<Self> {
        Self::prepare(
            body,
            openings,
            lookup,
            supplement,
            limits,
            header_bytes,
            expected_bytes,
            false,
        )
    }

    #[allow(clippy::too_many_arguments, reason = "explicit package segments")]
    fn prepare<'opening>(
        body: &'a [u8],
        openings: impl Iterator<Item = &'opening RevealCore> + Clone,
        mut lookup: impl FnMut(&Hash) -> Option<&'a [u8]>,
        supplement: Option<&'a [u8]>,
        package: PackageLimits,
        header_bytes: usize,
        expected_bytes: Option<u64>,
        sibling: bool,
    ) -> Result<Self> {
        let limits = package.edits;
        let body_bytes = body.len() as u128;
        require(body_bytes <= limits.body, "package body bytes")?;
        let detached = openings.clone().try_fold(0u128, |bytes, opening| {
            bytes
                .checked_add(u128::from(opening.length))
                .ok_or(Failure::Invalid("payload length overflow"))
        })?;
        require(detached <= limits.payload, "detached payload limit")?;
        let supplement_bytes = supplement.map_or(0, |raw| raw.len() as u128);
        require(supplement_bytes <= package.page, "page supplement budget")?;
        let bytes = body_bytes
            .checked_add(detached)
            .and_then(|bytes| bytes.checked_add(supplement_bytes))
            .and_then(|bytes| u64::try_from(bytes).ok())
            .ok_or(Failure::Invalid("package length overflow"))?;
        require(
            bytes > 0 && expected_bytes.is_none_or(|expected| bytes == expected),
            "package length",
        )?;
        let block_bytes = u128::from(bytes)
            .checked_add(header_bytes as u128)
            .ok_or(Failure::Invalid("block bytes"))?;
        require(
            block_bytes <= package.block(supplement.is_some()),
            "block bytes",
        )?;

        let mut ranges = PackageRanges::default();
        ranges.push(body)?;
        let mut copies = BTreeMap::<Hash, (&'a [u8], bool)>::new();
        let mut bad_payload = false;
        // Each copy has the whole payload allowance, as in `package::read`
        // and `check_package`: an authenticated false length fails in all
        // three readers alike.
        for opening in openings {
            let (raw, owner_matches) = match copies.entry(opening.payload) {
                std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let raw = lookup(&opening.payload).ok_or(Failure::Pending)?;
                    if raw.len() as u128 > limits.payload {
                        return Err(Failure::Pending);
                    }
                    let owner_matches = h(HashContext::EditPayload, raw) == opening.payload;
                    if !owner_matches && !sibling {
                        return Err(Failure::Pending);
                    }
                    *entry.insert((raw, owner_matches))
                }
            };
            if raw.len() as u128 != u128::from(opening.length) {
                return Err(if owner_matches {
                    Failure::Invalid("signed payload length")
                } else {
                    Failure::Pending
                });
            }
            bad_payload |= !owner_matches;
            ranges.push(raw)?;
        }
        if let Some(raw) = supplement {
            ranges.push(raw)?;
        }
        Ok(Self {
            ranges,
            bad_payload,
        })
    }

    /// A signed part root can authenticate a contradictory body or payload ID.
    /// With a bad owner copy and a different part root, fetch a clean copy.
    /// A BlockBody 8 page's `supplement` follows the payloads, within its
    /// own PayloadBudget and allowance.
    #[allow(clippy::too_many_arguments, reason = "explicit package segments")]
    pub(super) fn check_sibling(
        body: &'a [u8],
        header: &BlockHeader,
        body_matches: bool,
        openings: impl Iterator<Item = &'a RevealCore> + Clone,
        lookup: impl FnMut(&Hash) -> Option<&'a [u8]>,
        supplement: Option<&'a [u8]>,
        limits: WireLimits,
    ) -> Result<u64> {
        let package = Self::prepare(
            body,
            openings,
            lookup,
            supplement,
            limits.into(),
            header.encoded_len(),
            Some(header.package_bytes),
            true,
        )?;
        let bad_payload = package.bad_payload;
        let summary = package.write_to(&mut std::io::sink(), None)?;
        let parts_match = summary.root == header.part_root;
        if !(body_matches && !bad_payload || parts_match) {
            return Err(Failure::Pending);
        }
        require(body_matches, "sibling body ID")?;
        require(!bad_payload, "sibling payload ID")?;
        require(parts_match, "package parts root")?;
        Ok(summary.parts)
    }

    /// Write to a staging sink. Publish its contents only after this returns
    /// successfully, including the root check when supplied and the sink flush.
    pub(super) fn write_to(
        &self,
        sink: &mut impl Write,
        expected_root: Option<Hash>,
    ) -> Result<PackageSummary> {
        let bytes = self.ranges.len();
        let capacity = bytes.min(PACKAGE_PART_BYTES as u64) as usize;
        let mut part = Vec::new();
        part.try_reserve_exact(capacity)
            .map_err(|_| Failure::Pending)?;
        let buffer = Cell::new(part);
        let mut segments = self.ranges.segments().filter(|raw| !raw.is_empty());
        let mut remaining = segments.next().unwrap_or_default();
        let mut sink_error = None;
        let root = nacre_codec::merkle_root_iter(std::iter::from_fn(|| {
            if remaining.is_empty() {
                remaining = segments.next()?;
            }
            let mut bytes = buffer.take();
            loop {
                let take = remaining.len().min(PACKAGE_PART_BYTES - bytes.len());
                let (prefix, rest) = remaining.split_at(take);
                bytes.extend_from_slice(prefix);
                remaining = rest;
                if bytes.len() == PACKAGE_PART_BYTES {
                    break;
                }
                let Some(next) = segments.next() else { break };
                remaining = next;
            }
            if let Err(error) = sink.write_all(&bytes) {
                sink_error = Some(error);
                return None;
            }
            Some(PackagePart {
                bytes,
                buffer: &buffer,
            })
        }));
        if let Some(error) = sink_error {
            return Err(error.into());
        }
        require(
            expected_root.is_none_or(|expected| root == expected),
            "package parts root",
        )?;
        sink.flush()?;
        Ok(PackageSummary {
            bytes,
            parts: bytes.div_ceil(PACKAGE_PART_BYTES as u64),
            root,
        })
    }

    pub(super) fn into_verified_ranges(self, root: Hash) -> Result<PackageRanges<'a>> {
        self.write_to(&mut std::io::sink(), Some(root))?;
        Ok(self.ranges)
    }
}

// The Merkle iterator owns each raw part until it has hashed it.
struct PackagePart<'a> {
    bytes: Vec<u8>,
    buffer: &'a Cell<Vec<u8>>,
}

impl AsRef<[u8]> for PackagePart<'_> {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for PackagePart<'_> {
    fn drop(&mut self) {
        self.bytes.clear();
        self.buffer.set(std::mem::take(&mut self.bytes));
    }
}

/// The limits of one package (16 Coverage and availability). The body and
/// edit payloads keep the effective limits: the landing minimum for an
/// opening, otherwise live. A listed coverage page's supplement has its own
/// live PayloadBudget, which alone extends BlockBytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PackageLimits {
    pub edits: WireLimits,
    pub page: u128,
}

impl PackageLimits {
    pub(super) fn new(edits: WireLimits, live: WireLimits) -> Self {
        Self {
            edits,
            page: live.payload,
        }
    }

    /// The live limits before a body's coverage option is decoded. Only a
    /// BlockBody 8 can list a page; any other version has no allowance.
    pub(super) fn preflight(live: WireLimits, version: BlockVersion) -> Self {
        let page = if version == BlockVersion::Founding {
            live.payload
        } else {
            0
        };
        Self { edits: live, page }
    }

    /// BlockBytes with or without a listed page.
    pub(super) fn block(self, page: bool) -> u128 {
        if page {
            self.edits.block.saturating_add(self.page)
        } else {
            self.edits.block
        }
    }
}

impl From<WireLimits> for PackageLimits {
    /// One set of limits for both streams, as for a block without an
    /// opening.
    fn from(limits: WireLimits) -> Self {
        Self::new(limits, limits)
    }
}

pub(super) struct BodyBounds {
    pub live: WireLimits,
    pub landing: Option<WireLimits>,
    pub max_edits: u64,
    pub migration: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use nacre_rules::{ParameterTable, trials};

    #[test]
    fn invalid_item_kind_stops_before_scores() {
        let mut wire = vec![0; 10];
        25u8.encode(&mut wire);
        let score = Score {
            value: 0,
            checks: List::new(vec![0; 4]).unwrap(),
        };
        0u32.encode(&mut wire);
        score.encode(&mut wire);
        score.encode(&mut wire);
        let mut reader = Reader::new(&wire);
        assert!(matches!(
            Item::decode(&mut reader),
            Err(nacre_codec::Error::InvalidValue("item kind"))
        ));
        assert_eq!(reader.remaining_bytes(), &wire[11..]);
    }

    #[test]
    fn swapped_item_rows_fail_before_detached_payload_lookup() {
        fn blob<'a>(fixture: &mut Reader<'a>) -> &'a [u8] {
            let size = VarU64::decode(fixture).unwrap().0;
            fixture.take(size as usize).unwrap()
        }
        let mut fixture = parity_section(2);
        let mut header = BlockHeader::decode_exact(blob(&mut fixture)).unwrap();
        Hash::decode(&mut fixture).unwrap();
        List::<u64, 1544>::decode(&mut fixture).unwrap();
        let prefix = blob(&mut fixture);
        let mut wire = prefix.to_vec();
        for position in 0..nacre_exam::DRAW_ROWS as u16 {
            Item {
                comparison: 1,
                position,
                kind: 0,
                ordinal: 0,
                baseline: Score {
                    value: 0,
                    checks: List::new(vec![]).unwrap(),
                },
                child: Score {
                    value: 0,
                    checks: List::new(vec![]).unwrap(),
                },
                histories: None,
            }
            .encode(&mut wire);
        }
        let rules = Rules::new(&ParameterTable::private_tiny()).unwrap();
        let limits = rules
            .order
            .capacity()
            .wire_limits(Exponents::default(), [0, 0]);
        let detached = BlockHeader::decode_exact(blob(&mut fixture))
            .unwrap()
            .package_bytes
            - prefix.len() as u64;
        header.package_bytes = wire.len() as u64 + detached;
        let starts = BTreeMap::new();
        header.body_id = h(HashContext::BlockBody, &wire);
        let body = Body::read(&wire, &header, &rules, &starts, limits, 1).unwrap();
        let mut input = BlockInput {
            header: Vec::new(),
            body: wire.clone(),
            payloads: BTreeMap::new(),
        };
        assert!(matches!(
            body.check_package(&input, &header, limits),
            Err(Failure::Pending)
        ));
        let start = prefix.len();
        let len = Item::MIN_ENCODED_LEN;
        input.body[start..start + 2 * len].rotate_left(len);
        header.body_id = h(HashContext::BlockBody, &input.body);
        assert!(matches!(
            Body::read(&input.body, &header, &rules, &starts, limits, 1),
            Err(Failure::Invalid("item order or check count"))
        ));
        wire[start] = 2;
        header.body_id = h(HashContext::BlockBody, &wire);
        assert!(matches!(
            Body::read(&wire, &header, &rules, &starts, limits, 1),
            Err(Failure::Invalid("item order or check count"))
        ));
    }

    #[test]
    fn python_signed_two_candidate_body_frames_raw_use_mode() {
        let mut fixture = Reader::new(include_bytes!(
            "../../../../reference/py/tests/fixtures/edit-registration.nbe"
        ));
        let header_len = VarU64::decode(&mut fixture).unwrap().0 as usize;
        let header = BlockHeader::decode_exact(fixture.take(header_len).unwrap()).unwrap();
        let body_len = VarU64::decode(&mut fixture).unwrap().0 as usize;
        let body = fixture.take(body_len).unwrap();
        assert_eq!(fixture.remaining(), 0);

        let mut reader = Reader::new(body);
        assert_eq!(u16::decode(&mut reader).unwrap(), 6);
        assert_eq!(VarU64::decode(&mut reader).unwrap().0, 2);
        let context = trials::decode_context(&mut reader).unwrap();
        let frozen = Exponents::default();
        let start = RegistrationStart {
            context,
            heights: trials::TrialParameters::default()
                .opening(context.start)
                .unwrap(),
            frozen,
        };
        let rules = Rules::new(&ParameterTable::private_tiny()).unwrap();
        let limits = rules.order.capacity().wire_limits(frozen, [0]);
        let body = Body::read(
            body,
            &header,
            &rules,
            &BTreeMap::from([(context.start, start)]),
            limits,
            1,
        )
        .unwrap();
        let [first, next] = body.registrations.as_slice() else {
            panic!("expected both registration records");
        };
        assert_eq!(first.parsed.author, next.parsed.author);
        let limits = rules.scaled_limits(frozen);
        assert!(first.declaration.decode(&limits).is_err());
        assert!(next.declaration.decode(&limits).is_ok());
    }
}
