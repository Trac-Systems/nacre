//! Public declarations, binding to an exact anchor, and selected openings.
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::sync::Arc;

use nacre_codec::{Decode, HashContext, Hasher, Reader};
use nacre_store::{
    ChargePlan, Config, Layout, Manifest, PinnedVersion, Release, StructuralChange, StructuralPlan,
    structural_bindings_batch,
};

use crate::operation::check_changes;
use crate::wire::{self, WireReader, Writer};
use crate::{
    Binding, Change, Charge, EditPayload, Error, Hash, Limits, Region, Result, VERSION, add, bound,
    host,
};

/// Forward-capacity check for the resulting configuration of a growth step.
pub type GrowthCheck<'a> = dyn Fn(&Config) -> Result<()> + 'a;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mode {
    Read,
    Write,
}
impl Mode {
    fn tag(self) -> u8 {
        match self {
            Self::Read => 0,
            Self::Write => 1,
        }
    }
    fn read(reader: &mut WireReader<impl Read>) -> Result<Self> {
        Ok(match reader.u8()? {
            0 => Self::Read,
            1 => Self::Write,
            tag => return Err(wire::unknown(tag)),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Use {
    pub mode: Mode,
    pub region: Region,
    pub expected: u64,
}
impl Use {
    fn encode(&self, limits: &Limits) -> Result<Vec<u8>> {
        let mut out = Writer::new(limits.declaration_bytes);
        out.u8(self.mode.tag())?;
        out.raw(&self.region.encode()?)?;
        out.u64(self.expected)?;
        Ok(out.finish())
    }
    fn read(reader: &mut WireReader<impl Read>) -> Result<Self> {
        Ok(Self {
            mode: Mode::read(reader)?,
            region: Region::read_from(reader)?,
            expected: reader.u64()?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Declaration {
    pub rebase: bool,
    pub layout_version: u64,
    pub changes: Vec<Change>,
    pub uses: Vec<Use>,
}

/// Registration framing retains the signed bytes until eligibility is checked.
#[derive(Clone, Copy, Debug)]
pub struct RegistrationDeclaration<'a> {
    raw: &'a [u8],
    pub changes: FramedEntries<'a>,
    pub uses: FramedEntries<'a>,
}

/// A framed declaration list, including its canonical count prefix.
#[derive(Clone, Copy, Debug)]
pub struct FramedEntries<'a> {
    raw: &'a [u8],
    count: usize,
}

impl<'a> FramedEntries<'a> {
    pub fn len(self) -> usize {
        self.count
    }

    pub fn is_empty(self) -> bool {
        self.count == 0
    }

    pub fn as_bytes(self) -> &'a [u8] {
        self.raw
    }
}

impl RegistrationDeclaration<'_> {
    pub fn decode(self, limits: &Limits) -> Result<Declaration> {
        Declaration::decode(self.raw, limits)
    }

    pub fn check(
        self,
        anchor: &PinnedVersion,
        context: TrialContext,
        limits: &Limits,
    ) -> Result<CheckedDeclaration> {
        self.decode(limits)?.check(anchor, context, limits)
    }
}

struct RegistrationLists {
    changes_at: u128,
    changes: usize,
    uses_at: u128,
    uses: usize,
}

impl Declaration {
    pub fn encode(&self, limits: &Limits) -> Result<Vec<u8>> {
        let mut out = Writer::new(limits.declaration_bytes);
        self.write_inner(limits, &mut out)?;
        Ok(out.finish())
    }

    pub fn write(&self, mut out: impl std::io::Write, limits: &Limits) -> Result<u128> {
        self.write_inner(
            limits,
            &mut Writer::streaming(&mut out, limits.declaration_bytes),
        )
    }

    fn write_inner(&self, limits: &Limits, out: &mut Writer) -> Result<u128> {
        limits.validate()?;
        self.check_counts(limits)?;
        self.check_semantics()?;
        out.u16(VERSION)?;
        out.u8(u8::from(self.rebase))?;
        out.u64(self.layout_version)?;
        out.count(self.changes.len(), limits.operations)?;
        for change in &self.changes {
            change.write(out)?;
        }
        out.count(self.uses.len(), limits.uses)?;
        let mut previous: Option<Vec<u8>> = None;
        for entry in &self.uses {
            let bytes = entry.encode(limits)?;
            if previous.as_ref().is_some_and(|p| p >= &bytes) {
                return Err(nacre_codec::Error::NonIncreasingSet.into());
            }
            out.raw(&bytes)?;
            previous = Some(bytes);
        }
        Ok(out.len())
    }

    pub fn decode(bytes: &[u8], limits: &Limits) -> Result<Self> {
        Self::read_sized(
            bytes,
            u64::try_from(bytes.len()).map_err(|_| Error::Limit("encoded bytes"))?,
            limits,
        )
    }

    /// Read one standalone object without allocating its complete wire image.
    pub fn read_sized(input: impl Read, length: u64, limits: &Limits) -> Result<Self> {
        limits.validate()?;
        wire::exact(input, length, limits.declaration_bytes, |r| {
            let declaration = Self::read_inner(r, limits)?;
            declaration.check_semantics()?;
            Ok(declaration)
        })
    }

    /// Decode the complete versioned Declaration embedded in a Commitment,
    /// leaving the remaining commitment fields unread.
    pub fn decode_from(reader: &mut Reader<'_>, limits: &Limits) -> Result<Self> {
        limits.validate()?;
        wire::embedded(reader, limits.declaration_bytes, |r| {
            let declaration = Self::read_inner(r, limits)?;
            declaration.check_semantics()?;
            Ok(declaration)
        })
    }

    /// Apply only encoded bounds and wire grammar to a candidate declaration.
    pub fn decode_registration_from<'a>(
        reader: &mut Reader<'a>,
        limits: &Limits,
    ) -> Result<RegistrationDeclaration<'a>> {
        limits.validate()?;
        let bytes = reader.remaining_bytes();
        let lists = wire::embedded(reader, limits.declaration_bytes, |r| {
            Self::read_registration_lists(r, limits)
        })?;
        let raw = &bytes[..bytes.len() - reader.remaining()];
        let uses_at = host(lists.uses_at)?;
        Ok(RegistrationDeclaration {
            raw,
            changes: FramedEntries {
                raw: &raw[host(lists.changes_at)?..uses_at],
                count: lists.changes,
            },
            uses: FramedEntries {
                raw: &raw[uses_at..],
                count: lists.uses,
            },
        })
    }

    /// Validate one embedded registration declaration without retaining its bytes.
    pub fn read_registration(reader: &mut WireReader<impl Read>, limits: &Limits) -> Result<()> {
        limits.validate()?;
        let allowance = limits.declaration_bytes.min(u128::MAX - reader.used());
        reader.with_limit(allowance, |r| {
            Self::read_registration_lists(r, limits).map(|_| ())
        })
    }

    fn read_registration_lists(
        r: &mut WireReader<impl Read>,
        limits: &Limits,
    ) -> Result<RegistrationLists> {
        wire::version(r, VERSION)?;
        r.bool()?;
        r.u64()?;
        let changes_at = r.used();
        let changes = wire::count(r, limits.operations, 1)?;
        for _ in 0..changes {
            Change::read_framing(r)?;
        }
        let uses_at = r.used();
        let uses = wire::count(r, limits.uses, 27)?;
        let mut previous = [0; 1 + Region::MAX_ENCODED_LEN + 8];
        let mut previous_len = 0;
        for _ in 0..uses {
            let mut current = [0; 1 + Region::MAX_ENCODED_LEN + 8];
            // Mode, tensor ordinal and option tag are followed by the optional slot.
            r.exact(&mut current[..10])?;
            let rank_at = if bool::decode_exact(&current[9..10])? {
                r.exact(&mut current[10..14])?;
                14
            } else {
                10
            };
            let rank = wire::count(r, 3, 8)?;
            if rank == 0 {
                return Err(Error::Invalid("region rank"));
            }
            current[rank_at] = rank as u8; // This canonical count always occupies one byte.
            let len = rank_at + 1 + 8 * rank + 8; // Coordinate pairs and expected version.
            r.exact(&mut current[rank_at + 1..len])?;
            if previous[..previous_len] >= current[..len] {
                return Err(nacre_codec::Error::NonIncreasingSet.into());
            }
            previous = current;
            previous_len = len;
        }
        Ok(RegistrationLists {
            changes_at,
            changes,
            uses_at,
            uses,
        })
    }

    pub(crate) fn read_inner(reader: &mut WireReader<impl Read>, limits: &Limits) -> Result<Self> {
        wire::version(reader, VERSION)?;
        let rebase = reader.bool()?;
        let layout_version = reader.u64()?;
        let changes = wire::list(reader, limits.operations, 1, Change::read)?;
        let n = wire::count(reader, limits.uses, 27)?;
        let mut uses = Vec::new();
        uses.try_reserve_exact(n)
            .map_err(|_| Error::Limit("allocation"))?;
        let mut previous: Option<Vec<u8>> = None;
        for _ in 0..n {
            let entry = Use::read(reader)?;
            let encoded = entry.encode(limits)?;
            if previous.as_ref().is_some_and(|p| p >= &encoded) {
                return Err(nacre_codec::Error::NonIncreasingSet.into());
            }
            previous = Some(encoded);
            uses.push(entry);
        }
        let declaration = Self {
            rebase,
            layout_version,
            changes,
            uses,
        };
        declaration.check_counts(limits)?;
        Ok(declaration)
    }

    pub fn id(&self, limits: &Limits) -> Result<Hash> {
        let mut hasher = Hasher::new(HashContext::EditDeclaration);
        self.write(&mut hasher, limits)?;
        Ok(hasher.finalize())
    }

    fn check_counts(&self, limits: &Limits) -> Result<()> {
        bound(self.uses.len() as u128, limits.uses, "uses")?;
        let destinations = self.uses.iter().filter(|u| u.mode == Mode::Write).count() as u128;
        bound(
            add(destinations, self.changes.len() as u128)?,
            limits.operations,
            "declared operations",
        )
    }

    fn check_semantics(&self) -> Result<()> {
        check_changes(self.changes.iter().copied())?;
        if self.rebase
            && (self.uses.is_empty()
                || self.changes.iter().any(|change| !change.requires_write())
                || self.uses.iter().any(|entry| entry.mode == Mode::Read))
        {
            return Err(Error::Invalid(
                "rebase declaration requires neutral structure and destinations only",
            ));
        }
        if !self.uses.iter().any(|entry| entry.mode == Mode::Write)
            && (!self.uses.is_empty()
                || self.changes.is_empty()
                || self.changes.iter().any(|c| c.requires_write()))
        {
            return Err(Error::Invalid("declaration has no destination"));
        }
        Ok(())
    }

    /// Check the public declaration independently, without the edit values.
    /// The caller supplies the authenticated trial anchor A and rule/trial
    /// context selected by 06, with the historical job reserve at a.
    /// Structural checks use only shape metadata.
    pub fn check(
        &self,
        anchor: &PinnedVersion,
        context: TrialContext,
        limits: &Limits,
    ) -> Result<CheckedDeclaration> {
        context.check_anchor(anchor)?;
        self.check_manifest(anchor.manifest(), context, limits)
    }

    /// Preflight against the manifest of an authenticated release. This
    /// check does not need the anchor's field contents.
    pub fn check_manifest(
        &self,
        manifest: &Manifest,
        context: TrialContext,
        limits: &Limits,
    ) -> Result<CheckedDeclaration> {
        self.check_manifest_with_growth(manifest, context, limits, None)
    }

    /// The resulting layout of a declaration that grows the model, None for
    /// a declaration without a growing change. A caller with its own
    /// endpoint price checks the forward capacity of this layout.
    pub fn growing_layout(
        &self,
        manifest: &Manifest,
        context: TrialContext,
        limits: &Limits,
    ) -> Result<Option<Config>> {
        if !self
            .store_changes()?
            .iter()
            .any(|change| change.requires_write())
        {
            return Ok(None);
        }
        Ok(self
            .prepare_structure(manifest, context, limits, None)?
            .map(|plan| plan.layout().config().clone()))
    }

    /// Run the caller's forward capacity check on each growing shape before
    /// checking the resulting footprint. The historical check is the default.
    pub fn check_manifest_with_growth(
        &self,
        manifest: &Manifest,
        context: TrialContext,
        limits: &Limits,
        growth: Option<&GrowthCheck<'_>>,
    ) -> Result<CheckedDeclaration> {
        context.validate()?;
        if manifest.model_hash() != context.anchor.point.model {
            return Err(Error::Stale("exact anchor manifest"));
        }
        let bytes = self.write(std::io::sink(), limits)?;
        let structure = self.prepare_structure(manifest, context, limits, growth)?;
        match &structure {
            Some(plan) => {
                self.check_layout(manifest, plan.layout(), context, limits, Some(plan), bytes)
            }
            None => self.check_layout(manifest, manifest, context, limits, None, bytes),
        }
    }

    /// Confirm the operation is available under the 04 selector
    /// authenticated by the node for this trial, then check its footprint.
    pub fn check_under_selector(
        &self,
        anchor: &PinnedVersion,
        context: TrialContext,
        selector: u16,
        limits: &Limits,
    ) -> Result<CheckedDeclaration> {
        if !matches!(
            selector,
            4 | crate::EDIT_DEFINITION | crate::D21D_EDIT_DEFINITION
        ) {
            return Err(Error::Invalid("edit selector"));
        }
        if selector == 4 && self.rebase && !self.changes.is_empty() {
            return Err(Error::Invalid(
                "neutral structural rebase is unavailable under edit selector 4",
            ));
        }
        self.check(anchor, context, limits)
    }

    pub(crate) fn prepare_structure(
        &self,
        manifest: &Manifest,
        context: TrialContext,
        limits: &Limits,
        growth: Option<&GrowthCheck<'_>>,
    ) -> Result<Option<StructuralPlan>> {
        if self.layout_version != context.anchor.point.height {
            return Err(Error::Stale("layout version"));
        }
        if self.changes.is_empty() {
            return Ok(None);
        }
        let changes = self.store_changes()?;
        let grows = changes.iter().any(|change| change.requires_write());
        let protected = if grows && growth.is_none() {
            limits.historical_job_work.max(
                manifest
                    .config()
                    .service_work()
                    .map_err(nacre_store::Error::from)?,
            )
        } else {
            0
        };
        let plan = StructuralPlan::preflight_checked(
            manifest,
            &changes,
            limits.structural_cells,
            |config, change| {
                if change.requires_write() {
                    if let Some(check) = growth {
                        check(config)?;
                    } else {
                        check_forward_work(config, limits.score_budget, protected)?;
                    }
                }
                Ok::<_, Error>(())
            },
        )?;
        if grows && growth.is_none() {
            check_forward_capacity(plan.layout(), limits)?;
        }
        Ok(Some(plan))
    }

    pub(crate) fn store_changes(&self) -> Result<Vec<StructuralChange>> {
        self.changes
            .iter()
            .map(|change| change.store_change())
            .collect()
    }

    fn check_layout(
        &self,
        manifest: &Manifest,
        layout: &impl Layout,
        context: TrialContext,
        limits: &Limits,
        structure: Option<&StructuralPlan>,
        bytes: u128,
    ) -> Result<CheckedDeclaration> {
        let mut accesses: Vec<Access> = Vec::new();
        let mut destinations = Vec::new();
        let mut sources = Vec::new();
        let mut cells = 0;
        let mut shapes = BTreeSet::new();
        for entry in &self.uses {
            if entry.expected != context.anchor.point.height {
                return Err(Error::Stale("region version"));
            }
            let n = entry.region.cells()?;
            bound(n, limits.cells, "declared region cells")?;
            let binding = entry.region.resolve(layout)?;
            match entry.mode {
                Mode::Read => sources.push(entry.region.clone()),
                Mode::Write => {
                    cells = add(cells, n)?;
                    bound(cells, limits.cells, "declared destination cells")?;
                    shapes.insert(region_lengths(&entry.region));
                    destinations.push(entry.region.clone());
                }
            }
            accesses.push(Access {
                mode: entry.mode,
                binding,
            });
        }
        let mut access_order = (0..accesses.len()).collect::<Vec<_>>();
        access_order.sort_unstable_by_key(|&index| {
            let binding = &accesses[index].binding;
            (owner(binding), binding.axes[0].lo)
        });
        let mut active = Vec::<&Binding>::new();
        let mut previous = None;
        for &index in &access_order {
            let Access { mode, binding } = &accesses[index];
            if *mode == Mode::Read {
                continue;
            }
            if previous != Some(owner(binding)) {
                active.clear();
                previous = Some(owner(binding));
            } else {
                active.retain(|other| other.axes[0].hi > binding.axes[0].lo);
            }
            if active.iter().any(|other| other.conflicts(binding)) {
                return Err(Error::Invalid("intersecting destinations"));
            }
            active.push(binding);
        }
        for source in &sources {
            if !shapes.contains(&region_lengths(source)) {
                return Err(Error::Invalid(
                    "declared source has no matching destination shape",
                ));
            }
        }
        let changes = self.store_changes()?;
        let plan = if let Some(structure) = structure {
            structure.charge(manifest, &destinations, &sources, limits.chunks)?
        } else {
            ChargePlan::preflight_edit(
                manifest,
                layout,
                None,
                &destinations,
                &sources,
                limits.chunks,
            )?
        };
        let implicit = if let Some(structure) = structure {
            Some(Implicit {
                global: changes.iter().any(|change| change.owner().is_none()),
                owners: changes.iter().filter_map(|change| change.owner()).collect(),
                old: structural_bindings_batch(manifest, &changes)?,
                new: structural_bindings_batch(layout, &changes)?,
                cells: structure.cells(),
            })
        } else {
            None
        };
        Ok(CheckedDeclaration {
            context,
            limits: *limits,
            declaration: self.clone(),
            accesses,
            access_order,
            implicit,
            charge: plan.charge(),
            destination_cells: cells,
            bytes,
        })
    }
}

fn region_lengths(region: &Region) -> [u32; 3] {
    let mut lengths = [0; 3];
    for (length, span) in lengths.iter_mut().zip(&region.axes) {
        *length = span.hi - span.lo;
    }
    lengths
}

/// 06 reserves two worst panels, one position and a protected service job.
fn check_forward_work(config: &Config, budget: u128, protected: u128) -> Result<()> {
    let panel = config
        .worst_panel_work()
        .map_err(nacre_store::Error::from)?;
    let service = config.service_work().map_err(nacre_store::Error::from)?;
    let work = add(
        add(crate::mul(2, panel)?, 1_073_741_824)?,
        protected.max(service),
    )?;
    bound(work, budget, "forward score capacity")
}

fn check_forward_capacity(layout: &impl Layout, limits: &Limits) -> Result<()> {
    let mut shortest = None;
    for (name, geometry) in layout.geometries() {
        if geometry.shape().len() == 1 && !name.ends_with(".mlp.gate.e_score_correction_bias") {
            let length = geometry.chunk_elements(geometry.chunk_count() - 1)? as u128;
            shortest = Some(shortest.map_or(length, |n: u128| n.min(length)));
        }
    }
    let shortest = shortest.ok_or(Error::Invalid("no rank-one field for forward capacity"))?;
    bound(
        crate::mul(8, shortest)?,
        limits.chunks.bytes,
        "forward chunk bytes",
    )?;
    bound(1, limits.chunks.positions, "forward chunk positions")?;
    bound(76, limits.payload_bytes, "forward payload bytes")?;
    bound(
        76,
        limits.block_payload_bytes,
        "forward block payload bytes",
    )?;
    bound(40, limits.declaration_bytes, "forward declaration bytes")?;
    bound(4, limits.text_bytes, "forward recipe text bytes")
}

impl EditPayload {
    /// Reconstruct the public reservation set at the committed anchor height.
    /// No merging of rectangles or sorting by numerical coordinates occurs.
    pub fn declaration(&self, anchor_height: u64, limits: &Limits) -> Result<Declaration> {
        self.usage(limits)?;
        self.declaration_inner(anchor_height, limits)
    }

    pub(crate) fn declaration_inner(
        &self,
        anchor_height: u64,
        limits: &Limits,
    ) -> Result<Declaration> {
        let mut entries = BTreeMap::new();
        for op in &self.operations {
            for (mode, region) in [(Mode::Read, op.source()), (Mode::Write, op.destination())] {
                if let Some(region) = region {
                    let entry = Use {
                        mode,
                        region: region.clone(),
                        expected: anchor_height,
                    };
                    let key = entry.encode(limits)?;
                    if entries.insert(key, entry).is_some() && mode == Mode::Write {
                        return Err(Error::Invalid("repeated destination"));
                    }
                    bound(entries.len() as u128, limits.uses, "uses")?;
                }
            }
        }
        let declaration = Declaration {
            rebase: self.rebase,
            layout_version: anchor_height,
            changes: self.operations.iter().map_while(|op| op.change()).collect(),
            uses: entries.into_values().collect(),
        };
        declaration.write(std::io::sink(), limits)?;
        Ok(declaration)
    }
}

/// The trial selected by 06 on the checked branch. Supply the release at
/// a−1 and the schedule (a, j, f, b) from the same trial. The actual carrying
/// height varies independently and is supplied only when building a Prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrialContext {
    pub anchor: Release,
    pub rules: Hash,
    pub start: u64,
    pub trial: u64,
    pub first_inclusion: u64,
    pub last_inclusion: u64,
}
impl TrialContext {
    fn validate(&self) -> Result<()> {
        if self.anchor.point.height.checked_add(1) != Some(self.start) {
            return Err(Error::Stale("trial start"));
        }
        if self.first_inclusion <= self.start || self.first_inclusion > self.last_inclusion {
            return Err(Error::Invalid("trial inclusion window"));
        }
        Ok(())
    }
    pub(crate) fn check_anchor(&self, anchor: &PinnedVersion) -> Result<()> {
        self.validate()?;
        if *anchor.release() != self.anchor
            || anchor.manifest().model_hash() != self.anchor.point.model
        {
            return Err(Error::Stale("exact anchor release"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Access {
    pub mode: Mode,
    pub binding: Binding,
}
impl Access {
    pub fn conflicts(&self, other: &Self) -> bool {
        (self.mode == Mode::Write || other.mode == Mode::Write)
            && self.binding.conflicts(&other.binding)
    }
}

/// Registration-time result. Construction is restricted to the checked
/// declaration path. Access order matches the canonical Use order.
#[derive(Clone, Debug)]
pub struct CheckedDeclaration {
    pub(crate) context: TrialContext,
    pub(crate) limits: Limits,
    pub(crate) declaration: Declaration,
    pub(crate) accesses: Vec<Access>,
    access_order: Vec<usize>,
    implicit: Option<Implicit>,
    pub(crate) charge: Charge,
    pub(crate) destination_cells: u128,
    bytes: u128,
}

#[derive(Clone, Debug)]
struct Implicit {
    global: bool,
    owners: BTreeSet<nacre_store::Block>,
    old: Vec<Binding>,
    new: Vec<Binding>,
    cells: u128,
}

impl Implicit {
    fn conflicts(&self, binding: &Binding) -> bool {
        self.global
            || [&self.old, &self.new].iter().any(|side| {
                side.binary_search_by(|candidate| {
                    (&candidate.name, candidate.slot).cmp(&(&binding.name, binding.slot))
                })
                .is_ok_and(|i| side[i].conflicts(binding))
            })
    }
}

fn owner(binding: &Binding) -> (&str, Option<u32>) {
    (binding.name.as_str(), binding.slot)
}

impl CheckedDeclaration {
    pub fn context(&self) -> TrialContext {
        self.context
    }
    pub fn declaration(&self) -> &Declaration {
        &self.declaration
    }
    pub fn accesses(&self) -> &[Access] {
        &self.accesses
    }
    pub fn charge(&self) -> Charge {
        self.charge
    }
    pub fn destination_cells(&self) -> u128 {
        self.destination_cells
    }
    pub fn encoded_bytes(&self) -> u128 {
        self.bytes
    }
    pub fn structural_cells(&self) -> u128 {
        self.implicit.as_ref().map_or(0, |implicit| implicit.cells)
    }
    /// Full old and new dependencies of the structural step, held as writes.
    pub fn implicit_writes(&self) -> impl Iterator<Item = &Binding> {
        self.implicit
            .iter()
            .flat_map(|implicit| implicit.old.iter().chain(&implicit.new))
    }
    pub fn conflicts(&self, other: &Self) -> bool {
        self.implicit
            .as_ref()
            .zip(other.implicit.as_ref())
            .is_some_and(|(a, b)| a.global || b.global || !a.owners.is_disjoint(&b.owners))
            || self.accesses.iter().any(|access| {
                other
                    .matching_accesses(&access.binding)
                    .any(|other| access.conflicts(other))
            })
            || self.implicit.as_ref().is_some_and(|implicit| {
                other
                    .accesses
                    .iter()
                    .any(|a| implicit.conflicts(&a.binding))
            })
            || other.implicit.as_ref().is_some_and(|implicit| {
                self.accesses.iter().any(|a| implicit.conflicts(&a.binding))
            })
    }

    /// Resolve every dependency by its stable binding on the actual prefix.
    /// Even a prior bit-identical write invalidates an intersecting region.
    pub fn rebind(&self, manifest: &Manifest, accepted_writes: &[Binding]) -> Result<Vec<Region>> {
        self.check_structure_base(accepted_writes)?;
        let structure =
            self.declaration
                .prepare_structure(manifest, self.context, &self.limits, None)?;
        match structure {
            Some(plan) => self.rebind_layout(plan.layout(), accepted_writes),
            None => self.rebind_layout(manifest, accepted_writes),
        }
    }

    pub(crate) fn check_structure_base(&self, accepted_writes: &[Binding]) -> Result<()> {
        if self
            .implicit
            .as_ref()
            .is_some_and(|implicit| accepted_writes.iter().any(|w| implicit.conflicts(w)))
        {
            return Err(Error::Stale("prior accepted structural dependency"));
        }
        Ok(())
    }

    pub(crate) fn rebind_layout(
        &self,
        layout: &impl Layout,
        accepted_writes: &[Binding],
    ) -> Result<Vec<Region>> {
        self.check_prior_writes(accepted_writes)?;
        let ordinals = layout
            .geometries()
            .enumerate()
            .map(|(i, (name, _))| (name, i))
            .collect::<BTreeMap<_, _>>();
        self.accesses
            .iter()
            .map(|access| {
                let ordinal = ordinals
                    .get(access.binding.name.as_str())
                    .ok_or(Error::Stale("missing region owner"))?;
                access
                    .binding
                    .rebind_at(layout, *ordinal)
                    .map_err(|_| Error::Stale("changed region binding"))
            })
            .collect()
    }

    pub(crate) fn check_prior_writes(&self, accepted_writes: &[Binding]) -> Result<()> {
        if accepted_writes.iter().any(|write| {
            self.matching_accesses(write)
                .any(|access| write.conflicts(&access.binding))
        }) {
            return Err(Error::Stale("prior accepted write"));
        }
        Ok(())
    }

    /// Strict cross-trial conflict checks for a declaration without rebase permission.
    pub fn check_intervening<'a>(
        &self,
        writes: impl IntoIterator<Item = &'a [Binding]>,
        reads: impl IntoIterator<Item = &'a [Binding]>,
    ) -> Result<()> {
        for writes in writes {
            self.check_prior_writes(writes)?;
            self.check_structure_base(writes)?;
        }
        for reads in reads {
            self.check_prior_reads(reads)?;
        }
        Ok(())
    }

    /// Strict inclusion against earlier accepted reads: any write here,
    /// including an implicit structural dependency, conflicts with an
    /// overlapping read. Two reads coexist.
    pub(crate) fn check_prior_reads(&self, accepted_reads: &[Binding]) -> Result<()> {
        if accepted_reads.iter().any(|read| {
            self.matching_accesses(read)
                .any(|access| access.mode == Mode::Write && read.conflicts(&access.binding))
                || self
                    .implicit
                    .as_ref()
                    .is_some_and(|implicit| implicit.conflicts(read))
        }) {
            return Err(Error::Stale("prior accepted read"));
        }
        Ok(())
    }

    pub(crate) fn check_mapped_writes(
        &self,
        writes: &[Binding],
        before: &Config,
        after: &Config,
    ) -> Result<()> {
        if writes.iter().any(|write| {
            self.matching_accesses(write)
                .any(|access| write.mapped_conflicts(&access.binding, before, after))
        }) {
            return Err(Error::Stale(
                "intervening write intersects mapped destination",
            ));
        }
        Ok(())
    }

    fn matching_accesses(&self, binding: &Binding) -> impl Iterator<Item = &Access> {
        let start = self
            .access_order
            .partition_point(|&index| owner(&self.accesses[index].binding) < owner(binding));
        let end = self
            .access_order
            .partition_point(|&index| owner(&self.accesses[index].binding) <= owner(binding));
        self.access_order[start..end]
            .iter()
            .map(|&index| &self.accesses[index])
    }
}

/// A checked declaration selected for the actual landing sequence.
#[derive(Clone, Debug)]
pub struct AdmittedDeclaration(Arc<CheckedDeclaration>);
impl AdmittedDeclaration {
    pub fn checked(&self) -> &CheckedDeclaration {
        &self.0
    }
}

/// Reservations for the listed openings at b. Construct empty and admit
/// only the actual Accepted subsequence in its authenticated 06 order.
/// Use the frozen registration limits here and the effective landing
/// limits on Prefix. Declarations can be preflighted in isolation without
/// creating this value or reserving any overlapping region.
#[derive(Debug)]
pub struct AdmissionLocks {
    context: TrialContext,
    limits: Limits,
    winners: Vec<Arc<CheckedDeclaration>>,
    uses: u128,
}
impl AdmissionLocks {
    pub fn new(context: TrialContext, limits: Limits) -> Result<Self> {
        context.validate()?;
        limits.validate()?;
        Ok(Self {
            context,
            limits,
            winners: Vec::new(),
            uses: 0,
        })
    }

    /// Validate exactly the openings the producer listed. Losing, stale or
    /// omitted registrations never enter this list or influence its locks.
    pub fn select(
        context: TrialContext,
        frozen_limits: Limits,
        listed: impl IntoIterator<Item = CheckedDeclaration>,
    ) -> Result<Vec<AdmittedDeclaration>> {
        let mut locks = Self::new(context, frozen_limits)?;
        listed
            .into_iter()
            .map(|checked| {
                locks
                    .admit(checked)?
                    .ok_or(Error::Invalid("incompatible selected openings"))
            })
            .collect()
    }
    pub fn len(&self) -> usize {
        self.winners.len()
    }
    pub fn is_empty(&self) -> bool {
        self.winners.is_empty()
    }
    pub fn uses(&self) -> u128 {
        self.uses
    }
    pub fn can_admit(&self, checked: &CheckedDeclaration) -> Result<bool> {
        if checked.context != self.context || checked.limits != self.limits {
            return Err(Error::Stale("admission context"));
        }
        Ok((self.winners.len() as u128) < self.limits.winners
            && add(self.uses, checked.declaration.uses.len() as u128)? <= self.limits.declared_uses
            && !self.winners.iter().any(|w| w.conflicts(checked)))
    }
    pub fn admit(&mut self, checked: CheckedDeclaration) -> Result<Option<AdmittedDeclaration>> {
        if !self.can_admit(&checked)? {
            return Ok(None);
        }
        let uses = add(self.uses, checked.declaration.uses.len() as u128)?;
        self.winners
            .try_reserve(1)
            .map_err(|_| Error::Limit("allocation"))?;
        let checked = Arc::new(checked);
        self.winners.push(Arc::clone(&checked));
        self.uses = uses;
        Ok(Some(AdmittedDeclaration(checked)))
    }
}
