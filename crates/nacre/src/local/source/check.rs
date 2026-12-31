//! Private preflight of a reviewed edit against a checked training anchor.

use crate::local::Verification as Verify;
use nacre_codec::{HashContext, h};
use nacre_edit::{
    AdmissionLocks, CheckedDeclaration, Declaration, EditPayload, Limits, Prefix, TrialContext,
};
use nacre_order::node::{BountyTagCheck, BountyTagPlan, EditSafety, EditSafetyPin};
use nacre_rules::{
    Formats, RuleSet,
    admission::ResourceCharge,
    capacity::{
        CapacityParameters, ForwardTerms, POSITION_COST, check_after_decay, endpoint_price,
        work_charge,
    },
};
use nacre_store::{Binding as RegionBinding, Layout as _, ShapeMap, StructuralPlan};

use super::*;
use crate::local::codec::{check_size, encode_document, write_value};
use crate::{
    agent::build,
    local::{
        branch,
        capacity::{EditCapacity, payload_size},
        objects::{ObjectStore, Reference},
    },
};
#[cfg(test)]
use crate::{
    agent::build::VerifiedPayload,
    local::{codec::decode_document, owners::api_hasher},
};
use nacre_host::alloc::{self, Scope};

const VERDICT: &str = "Verdict";

#[path = "check/growth.rs"]
mod growth;

fn proposed_tips(input: &Value) -> Result<u128> {
    input.get("proposed_tips").map_or(Ok(0), |value| {
        value
            .as_str()
            .and_then(|amount| amount.parse().ok())
            .ok_or(Code::InvalidArgument)
    })
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Input {
    Probe(Hash),
    Data(Hash),
    RecipeLog(Hash),
}

/// An indexed entry from the same private review domain as the build.
/// Callers query metadata only. The build importer verified the input bytes.
pub(crate) struct ReviewedInput {
    pub provenance: Provenance,
    /// A log index is missing while any reviewed child is unavailable.
    pub bytes: Option<u64>,
}

/// Supplied by the custodian from its review domain. Runtime lookups only
/// consult admitted inputs.
#[derive(Clone, Copy)]
pub(crate) enum Provenance {
    Reviewed { available_at: u64 },
    Unreviewed,
    UnseenAudit,
}

#[derive(Clone, Copy)]
pub(crate) struct Allowance {
    /// Input bytes processed, including owner verification and each replay.
    pub read_bytes: u128,
    pub lookups: u64,
    /// Host-provided workspace reservation for the buffered owner codecs and
    /// edit engine. Logical buffer estimates are used for early admission.
    pub workspace: u64,
    pub verdict_bytes: u64,
    shortfall: Option<Shortfall>,
}

#[derive(Clone, Copy)]
struct Shortfall {
    resource: &'static str,
    required: u128,
    available: u128,
}

impl Allowance {
    fn read(&mut self, bytes: u64) -> Result<()> {
        let bytes = u128::from(bytes);
        self.require("payload read work", bytes, self.read_bytes)?;
        self.read_bytes -= bytes;
        Ok(())
    }

    fn fit(&mut self, bytes: u128) -> Result<()> {
        self.require("workspace", bytes, u128::from(self.workspace))
    }

    fn require(&mut self, resource: &'static str, required: u128, available: u128) -> Result<()> {
        if required > available {
            self.shortfall = Some(Shortfall {
                resource,
                required,
                available,
            });
            return Err(Code::LimitExceeded);
        }
        Ok(())
    }

    fn scoring_refusal(&mut self, occupied: u128, error: Unscored) -> Code {
        let error = match error {
            Unscored::Refused(error) => error,
            Unscored::Code(code) => return code,
        };
        if let Failure::CapacityPending(report) = &error
            && let Some(shortfall) = report.memory_shortfall.filter(|bytes| *bytes > 0)
            && let Some(available) = report.available_memory
        {
            self.shortfall = Some(Shortfall {
                resource: "workspace",
                required: (occupied + available).saturating_add(shortfall),
                available: occupied + available,
            });
        }
        read_code(error)
    }

    fn check_input(
        &mut self,
        input: Input,
        at: At,
        ref_bytes: u128,
        reviewed: &mut impl FnMut(Input) -> Option<ReviewedInput>,
    ) -> Assessment<()> {
        self.lookups = self.lookups.checked_sub(1).ok_or(Code::LimitExceeded)?;
        let approved = reviewed(input).ok_or(Code::PermissionDenied)?;
        match approved.provenance {
            Provenance::Reviewed { available_at } if available_at <= at.height => {}
            _ => return Err(Code::PermissionDenied.into()),
        }
        if u128::from(approved.bytes.ok_or(Code::MissingData)?) > ref_bytes {
            return Err(Refusal::Invalid("recipe input bytes"));
        }
        Ok(())
    }
}

#[cfg(test)]
fn with_workspace<T>(
    host: &Budget,
    allowance: &mut Allowance,
    work: impl FnOnce(&mut Allowance) -> Result<T>,
) -> Result<T> {
    let _reservation = reserve(host, allowance.workspace)?;
    Workspace::open(allowance)?.run(allowance, |allowance, _| work(allowance))
}

#[cfg(test)]
fn measured_workspace<T, E: From<Code>>(
    limit: usize,
    work: impl FnOnce(&Scope) -> std::result::Result<T, E>,
) -> (std::result::Result<T, E>, usize) {
    if !alloc::SUPPORTED || !alloc::installed() {
        return (Err(Code::Unavailable.into()), 0);
    }
    let scope = Scope::new(limit);
    let result = scope.run(|| work(&scope));
    let peak = scope.peak();
    let result = if peak > scope.limit() {
        Err(Code::LimitExceeded.into())
    } else {
        result
    };
    (result, peak)
}

/// The 04 selector of the local edit replay. The founding catalog versions
/// the whole definition set, so every file of a founding network carries
/// the founding version while its edit payloads keep the current 04 replay
/// grammar. A block checks those edits, whatever built them, without a
/// selector: Grow only on a manifest 2 model, neutral structural rebase
/// allowed. Selector 7 replays them the same way.
fn edit_selector(parameters: &nacre_rules::ParameterTable, formats: &Formats) -> u16 {
    let selector = formats.catalog()[4].version;
    if parameters.is_founding() && selector == nacre_rules::FOUNDING_FORMAT_VERSION {
        nacre_edit::D21D_EDIT_DEFINITION
    } else {
        selector
    }
}

#[derive(Clone, Copy)]
struct Terms {
    context: TrialContext,
    last_registration: u64,
    selector: u16,
    frozen: Limits,
    unit: Limits,
    commit_unit: u128,
    capacity: CapacityParameters,
    /// The founding price flag and B at the anchor.
    forward: ForwardTerms,
}

impl Terms {
    fn from_pin<D>(pin: &ReadPin<'_, D>, rules: &RuleSet, formats: &Formats) -> Result<Self> {
        let parameters = pin.parameters();
        let rules_id = pin
            .header()
            .map_or(pin.genesis().rules, |header| header.rules);
        if rules.hash() != rules_id
            || rules.formats != formats.hash()
            || rules.parameters != parameters.hash()
        {
            return Err(Code::Unavailable);
        }
        if parameters.value(4, "Version") != Some(u128::from(nacre_edit::VERSION))
            || parameters.value(4, "Axes") != Some(3)
        {
            return Err(Code::Unavailable);
        }
        let start = pin
            .at()
            .height
            .checked_add(1)
            .ok_or(Code::InvalidArgument)?;
        let capacity = EditCapacity::read(pin, start)?;
        if capacity.rules != rules_id || capacity.release != pin.release() {
            return Err(Code::Unavailable);
        }
        let training = capacity.wire;
        let parameter = |name| {
            parameters
                .value(6, name)
                .and_then(|value| u64::try_from(value).ok())
                .ok_or_else(|| Verify::TrialParameter.refuse())
        };
        let end = |name| {
            start
                .checked_sub(1)
                .and_then(|anchor| anchor.checked_add(parameter(name).ok()?))
                .ok_or(Code::InvalidArgument)
        };
        let close = end("RegisterBlocks")?;
        let landing = end("TrialBlocks")?;
        let attempt = training.attempt;
        if attempt.anchor != pin.at().block_id || attempt.start != start {
            return Err(Code::Unavailable);
        }
        Ok(Self {
            context: TrialContext {
                anchor: pin.release(),
                rules: rules_id,
                start,
                trial: attempt.trial,
                first_inclusion: landing,
                last_inclusion: landing,
            },
            last_registration: close,
            selector: edit_selector(parameters, formats),
            frozen: training.edit,
            unit: pin.unit_edit_limits(),
            commit_unit: parameters
                .value(6, "CommitBytes")
                .ok_or_else(|| Verify::CommitBytes.refuse())?,
            capacity: CapacityParameters::from_table(parameters),
            forward: pin.forward_terms(),
        })
    }

    fn registration_open(&self, head: u64) -> Result<()> {
        if head >= self.last_registration {
            return Err(Code::StaleReference);
        }
        Ok(())
    }

    fn live_head<'a, S: CatalogSource, D: Clone>(
        &self,
        node: &'a Coordinator<S, D>,
    ) -> Result<ReadPin<'a, D>> {
        let current = node.read(Select::Height(0)).map_err(read_code)?.snapshot();
        self.registration_open(current.head.height)?;
        let head = node.read_on(current, Select::Head).map_err(read_code)?;
        if head
            .ancestor_release(self.context.start - 1)
            .map_err(read_code)?
            != self.context.anchor
            || (current.head.height >= self.context.start
                && !head.trial_starts().contains(&self.context.start))
        {
            return Err(Code::StaleReference);
        }
        Ok(head)
    }
}

/// A checked source and exact import receipt. A caller's Ref may identify
/// these bytes but cannot supply provenance or a predicted base model.
#[derive(Clone)]
pub(crate) struct Check {
    source: Source,
    terms: Terms,
    receipt: build::Scope,
    reference: Reference,
    minimum: u128,
}

impl Check {
    #[cfg(test)]
    pub(crate) fn prepare<S: CatalogSource, D: Clone>(
        node: &Coordinator<S, D>,
        source: &Source,
        access: Access<'_>,
        (receipt, reference): (&VerifiedPayload, Reference),
        (rules, formats): (&RuleSet, &Formats),
    ) -> Result<Self> {
        if receipt.edit_payload()? != reference {
            return Err(Code::Unverified);
        }
        Self::from_receipt(
            node,
            source,
            access,
            (receipt.scope(), reference),
            (rules, formats),
        )
    }

    fn from_receipt<S: CatalogSource, D: Clone>(
        node: &Coordinator<S, D>,
        source: &Source,
        access: Access<'_>,
        (build, reference): (build::Scope, Reference),
        (rules, formats): (&RuleSet, &Formats),
    ) -> Result<Self> {
        if access.operation != WORK_CHECK_LOCAL || access.job.is_none() {
            return Err(Code::PermissionDenied);
        }
        let principal =
            blake3::derive_key("nacre/local/job-principal/v1", access.principal.as_bytes());
        if build.principal != principal || build.job.net != access.net {
            return Err(Code::PermissionDenied);
        }
        source.publish(node, access, |pin| {
            if pin.at() != build.at {
                return Err(Code::StaleReference);
            }
            let original = node
                .read_on(build.snapshot(), Select::At(build.at))
                .map_err(read_code)?;
            build.check_pin(&original)?;
            let terms = Terms::from_pin(pin, rules, formats)?;
            terms.live_head(node)?;
            Ok(Self {
                source: source.clone(),
                terms,
                receipt: build,
                reference,
                minimum: pin.ledger().state().minimum,
            })
        })
    }

    #[cfg(test)]
    pub(crate) fn run<S: CatalogSource, D: Clone>(
        &self,
        node: &Coordinator<S, D>,
        access: Access<'_>,
        objects: &mut ObjectStore,
        declaration: Option<&Declaration>,
        allowance: &mut Allowance,
        reviewed: impl FnMut(Input) -> Option<ReviewedInput>,
    ) -> Result<PendingVerdict> {
        let head = self
            .source
            .publish(node, access, |_| self.terms.live_head(node))?;
        with_workspace(&self.source.0.host, allowance, |allowance| {
            self.run_at(
                node,
                objects,
                declaration,
                allowance,
                reviewed,
                self.terms,
                Application::Preview {
                    minimum: self.minimum,
                },
            )
        })
        .map(|verdict| self.pending(head.snapshot(), verdict, 0))
    }

    #[allow(clippy::too_many_arguments)]
    fn run_at<S: CatalogSource, D: Clone>(
        &self,
        node: &Coordinator<S, D>,
        objects: &mut ObjectStore,
        declaration: Option<&Declaration>,
        allowance: &mut Allowance,
        reviewed: impl FnMut(Input) -> Option<ReviewedInput>,
        terms: Terms,
        application: Application<'_>,
    ) -> Result<Verdict> {
        let raw = self.load(
            node,
            objects,
            allowance,
            (&terms.frozen, application.limits(&terms.frozen)),
        )?;
        Verdict::from_assessment(assess(
            &self.source.0.version,
            &terms,
            &raw,
            declaration,
            application,
            allowance,
            reviewed,
        ))
    }

    /// The exact payload bytes of the receipt, read from the build's scope.
    fn load<S: CatalogSource, D: Clone>(
        &self,
        node: &Coordinator<S, D>,
        objects: &mut ObjectStore,
        allowance: &mut Allowance,
        (frozen, live): (&Limits, &Limits),
    ) -> Result<Vec<u8>> {
        let bytes = self.reference.bytes();
        payload_size(bytes, frozen, 0, 0)?;
        payload_size(bytes, live, 0, 0)?;
        allowance.fit(u128::from(bytes))?;
        let build = node
            .read_on(self.receipt.snapshot(), Select::At(self.receipt.at))
            .map_err(read_code)?;
        let scope = objects.scoped_job(self.receipt.principal, &build);

        allowance.read(bytes)?;
        let object = scope
            .resolve("EditPayload", self.reference)
            .map_err(|error| {
                if error == Code::NotFound {
                    Code::MissingData
                } else {
                    error
                }
            })?;
        allowance.read(bytes)?;
        let mut raw = Vec::new();
        alloc::try_reserve_exact(
            &mut raw,
            usize::try_from(bytes).map_err(|_| Code::LimitExceeded)?,
        )
        .map_err(|_| Code::LimitExceeded)?;
        object.copy_to(&mut raw)?;
        allowance.read(bytes)?;
        if u64::try_from(raw.len()).ok() != Some(bytes)
            || h(HashContext::EditPayload, &raw) != self.reference.id()
        {
            return Err(Verify::CheckPayload.refuse());
        }
        Ok(raw)
    }

    fn run_live<S: CatalogSource, D: Clone>(
        &self,
        node: &Coordinator<S, D>,
        access: Access<'_>,
        objects: &mut ObjectStore,
        (allowance, tips, bounty): (&mut Allowance, u128, Option<Hash>),
        lookup: impl FnOnce(&Release) -> Result<Option<Arc<PinnedVersion>>>,
        reviewed: impl FnMut(Input) -> Option<ReviewedInput>,
    ) -> Result<PendingVerdict> {
        self.prepare_live(node, access, objects, (allowance, tips), lookup, |_| {
            OnNode { node, bounty }
        })?
        .finish(allowance, reviewed)
    }

    /// The part of a live check that reads the node: the live head, the
    /// landing terms, the payload bytes and the panel's inputs. The
    /// workspace's measured scope opens here and is held until
    /// [`LiveCheck::finish`], which verifies the edit and scores its panel
    /// without the node. The caller holds the workspace's reservation.
    pub(in crate::local) fn prepare_live<S: CatalogSource, D: Clone, P: Panel>(
        &self,
        node: &Coordinator<S, D>,
        access: Access<'_>,
        objects: &mut ObjectStore,
        (allowance, tips): (&mut Allowance, u128),
        lookup: impl FnOnce(&Release) -> Result<Option<Arc<PinnedVersion>>>,
        panel: impl FnOnce(&ReadPin<'_, D>) -> P,
    ) -> Result<LiveCheck<P>> {
        let head = self
            .source
            .publish(node, access, |_| self.terms.live_head(node))?;
        if self.receipt.teacher_review.is_some() && self.receipt.at != head.at() {
            return Err(Code::StaleReference);
        }
        let landing = head
            .training_landing(self.terms.context.start)
            .map_err(|_| Code::Unavailable)?;
        let checked = EditCapacity::read(&head, self.terms.context.start)?;
        if checked.wire.edit != self.terms.frozen || checked.landing != landing.limits {
            return Err(Code::Unavailable);
        }
        let workspace = Workspace::open(allowance)?;
        let applied = workspace.run(allowance, |allowance, _| {
            if head.at().height < self.terms.context.start {
                let raw = self.load(
                    node,
                    objects,
                    allowance,
                    (&self.terms.frozen, &landing.limits),
                )?;
                let parameter = |name| head.parameters().value(6, name);
                let measure = self.receipt.teacher_review.map(|_| Measure {
                    panel: panel(&head),
                    at: head.at(),
                    floor: parameter("Floor"),
                    z_score: parameter("ZScore"),
                });
                return Ok(Applied::Opening {
                    raw,
                    limits: landing.limits,
                    forward: landing.forward,
                    measure,
                });
            }
            if landing.last_structure_or_transition >= self.terms.context.start {
                return Err(Code::StaleReference);
            }
            let parent = lookup(&landing.parent)?.ok_or(Code::MissingData)?;
            if *parent.release() != landing.parent
                || parent.manifest().model_hash() != landing.parent.point.model
            {
                return Err(Verify::LandingParent.refuse());
            }
            let touches = |interval: &[(u64, Arc<[RegionBinding]>)]| {
                interval.iter().try_fold(0_u128, |count, (_, entries)| {
                    count
                        .checked_add(entries.len() as u128)
                        .ok_or(Code::LimitExceeded)
                })
            };
            let touch_bytes = landing
                .writes
                .iter()
                .chain(landing.reads)
                .flat_map(|(_, rows)| rows.iter())
                .try_fold(0_u128, |bytes, binding| {
                    let cost = size_of::<RegionBinding>() as u128
                        + binding.name.len() as u128
                        + binding.shape.len() as u128 * size_of::<usize>() as u128
                        + binding.axes.len() as u128 * size_of::<nacre_store::Span>() as u128;
                    bytes.checked_add(cost).ok_or(Code::LimitExceeded)
                })?;
            allowance.fit(touch_bytes)?;
            let mut run_allowance = Allowance {
                workspace: allowance.workspace - touch_bytes as u64,
                ..*allowance
            };
            let collect = |interval: &[(u64, Arc<[RegionBinding]>)]| -> Result<Vec<RegionBinding>> {
                let count = usize::try_from(touches(interval)?).map_err(|_| Code::LimitExceeded)?;
                let mut bindings = Vec::new();
                alloc::try_reserve_exact(&mut bindings, count).map_err(|_| Code::LimitExceeded)?;
                bindings.extend(interval.iter().flat_map(|(_, rows)| rows.iter().cloned()));
                Ok(bindings)
            };
            // The real inclusion remains the trial's landing. Here only the
            // disposable prefix is applied at the next height of the live head.
            let mut terms = self.terms;
            terms.context.first_inclusion = head.at().height + 1;
            let (writes, reads) = (collect(landing.writes)?, collect(landing.reads)?);
            let raw = self.load(
                node,
                objects,
                &mut run_allowance,
                (&terms.frozen, &landing.limits),
            );
            allowance.read_bytes = run_allowance.read_bytes;
            allowance.lookups = run_allowance.lookups;
            allowance.shortfall = run_allowance.shortfall;
            Ok(Applied::Landing {
                raw: raw?,
                parent,
                limits: landing.limits,
                forward: landing.forward,
                minimum: head.ledger().state().minimum,
                writes,
                reads,
                terms: Box::new(terms),
                allowance: run_allowance,
            })
        })?;
        Ok(LiveCheck {
            check: self.clone(),
            head: head.snapshot(),
            workspace,
            applied,
            tips,
        })
    }

    fn pending(
        &self,
        previewed_head: BranchSnapshot,
        verdict: Verdict,
        tips: u128,
    ) -> PendingVerdict {
        PendingVerdict {
            source: self.source.clone(),
            reference: self.reference,
            terms: self.terms,
            previewed_head,
            verdict,
            tips,
        }
    }
}

/// A live check's node reads, taken under the node lock. [`Self::finish`]
/// verifies the edit and scores its panel on them with the node released.
pub(in crate::local) struct LiveCheck<P> {
    check: Check,
    head: BranchSnapshot,
    workspace: Workspace,
    applied: Applied<P>,
    tips: u128,
}

enum Applied<P> {
    Opening {
        raw: Vec<u8>,
        limits: Limits,
        forward: ForwardTerms,
        measure: Option<Measure<P>>,
    },
    Landing {
        raw: Vec<u8>,
        parent: Arc<PinnedVersion>,
        limits: Limits,
        forward: ForwardTerms,
        minimum: u128,
        writes: Vec<RegionBinding>,
        reads: Vec<RegionBinding>,
        terms: Box<Terms>,
        allowance: Allowance,
    },
}

/// The local panel of a teacher-reviewed opening and the head's terms for
/// its evidence.
struct Measure<P> {
    panel: P,
    at: At,
    floor: Option<u128>,
    z_score: Option<u128>,
}

impl<P: Panel> LiveCheck<P> {
    /// Verify the prepared edit in the reserved workspace. Nothing here
    /// reads the node: a head change is refused when the verdict is encoded.
    pub(in crate::local) fn finish(
        self,
        allowance: &mut Allowance,
        reviewed: impl FnMut(Input) -> Option<ReviewedInput>,
    ) -> Result<PendingVerdict> {
        let Self {
            check,
            head,
            workspace,
            applied,
            tips,
        } = self;
        let anchor = &check.source.0.version;
        let verdict = workspace.run(allowance, |allowance, scope| match applied {
            Applied::Opening {
                raw,
                limits,
                forward,
                measure,
            } => {
                let evidence = |parent: &PinnedVersion,
                                child: &nacre_edit::Candidate,
                                scratch: u128,
                                allowance: &mut Allowance| {
                    let measure = measure.as_ref().ok_or(Code::Internal)?;
                    // The panel scores in what the check leaves of its
                    // workspace, by the larger of the logical and the
                    // measured occupancy.
                    let occupied = scratch.max(scope.live() as u128);
                    allowance.fit(occupied)?;
                    let workspace = u128::from(allowance.workspace) - occupied;
                    let at = measure.at;
                    // The build and point retained with the result reproduce
                    // the independent panel's seed.
                    let mut seed =
                        blake3::Hasher::new_derive_key("nacre work/check-local panel v1");
                    seed.update(&check.receipt.job.id);
                    seed.update(&at.block_id);
                    seed.update(&child.manifest().model_hash());
                    let seed = *seed.finalize().as_bytes();
                    let safety = measure
                        .panel
                        .safety(at, parent, child, seed, workspace)
                        .map_err(|error| allowance.scoring_refusal(occupied, error))?;
                    let bounty = measure
                        .panel
                        .bounty(parent.manifest(), child.manifest(), workspace)
                        .map_err(|error| allowance.scoring_refusal(occupied, error))?;
                    let parameter =
                        |value: Option<u128>| value.ok_or_else(|| Verify::ScoreParameter.refuse());
                    Ok(EditEvidence {
                        safety,
                        bounty,
                        seed,
                        floor: parameter(measure.floor)?,
                        z_score: parameter(measure.z_score)?,
                    })
                };
                Verdict::from_assessment(assess(
                    anchor,
                    &check.terms,
                    &raw,
                    None,
                    Application::Opening {
                        minimum: check.minimum,
                        limits: &limits,
                        forward,
                        evidence: measure.as_ref().map(|_| &evidence as &MeasureEdit<'_>),
                    },
                    allowance,
                    reviewed,
                ))
            }
            Applied::Landing {
                raw,
                parent,
                limits,
                forward,
                minimum,
                writes,
                reads,
                terms,
                allowance: mut run_allowance,
            } => {
                let result = Verdict::from_assessment(assess(
                    anchor,
                    &terms,
                    &raw,
                    None,
                    Application::Landing {
                        parent: &parent,
                        limits: &limits,
                        forward,
                        minimum,
                        intervening_structure: false,
                        writes,
                        reads,
                    },
                    &mut run_allowance,
                    reviewed,
                ));
                allowance.read_bytes = run_allowance.read_bytes;
                allowance.lookups = run_allowance.lookups;
                allowance.shortfall = run_allowance.shortfall;
                result
            }
        })?;
        drop(workspace);
        Ok(check.pending(head, verdict, tips))
    }
}

/// The measured allocation scope of one live check's workspace. Each step
/// that runs in it is charged to the same counters, so a check measured in
/// several steps has the peak of one. The caller reserves the workspace's
/// bytes from the measured edit headroom and holds them while this lives.
struct Workspace {
    scope: Scope,
}

impl Workspace {
    fn open(allowance: &Allowance) -> Result<Self> {
        let limit = usize::try_from(allowance.workspace).map_err(|_| Code::LimitExceeded)?;
        if !alloc::SUPPORTED || !alloc::installed() {
            return Err(Code::Unavailable);
        }
        Ok(Self {
            scope: Scope::new(limit),
        })
    }

    /// Run one step. A peak beyond the workspace is refused, and recorded
    /// as its shortfall, even when the step itself succeeded.
    fn run<T>(
        &self,
        allowance: &mut Allowance,
        work: impl FnOnce(&mut Allowance, &Scope) -> Result<T>,
    ) -> Result<T> {
        let result = self.scope.run(|| work(allowance, &self.scope));
        allowance.fit(self.scope.peak() as u128)?;
        result
    }
}

/// Why a local panel did not score: the node's refusal, kept whole so a
/// measured memory shortfall can be reported, or the code of a fault taken
/// while its pin was prepared.
pub(in crate::local) enum Unscored {
    Refused(Failure),
    Code(Code),
}

impl From<Code> for Unscored {
    fn from(code: Code) -> Self {
        Self::Code(code)
    }
}

/// The local panel of a teacher-reviewed check (spec 13 §2).
pub(in crate::local) trait Panel {
    fn safety(
        &self,
        at: At,
        parent: &PinnedVersion,
        child: &nacre_edit::Candidate,
        seed: Hash,
        workspace: u128,
    ) -> std::result::Result<EditSafety, Unscored>;

    fn bounty(
        &self,
        parent: &nacre_store::Manifest,
        child: &nacre_store::Manifest,
        workspace: u128,
    ) -> std::result::Result<Option<BountyTagCheck>, Unscored>;
}

/// Scores on the coordinator's head while the caller holds the node.
struct OnNode<'a, S, D> {
    node: &'a Coordinator<S, D>,
    bounty: Option<Hash>,
}

impl<S: CatalogSource, D: Clone> Panel for OnNode<'_, S, D> {
    fn safety(
        &self,
        at: At,
        parent: &PinnedVersion,
        child: &nacre_edit::Candidate,
        seed: Hash,
        workspace: u128,
    ) -> std::result::Result<EditSafety, Unscored> {
        self.node
            .local_edit_safety(at, parent, child, seed, workspace)
            .map_err(Unscored::Refused)
    }

    fn bounty(
        &self,
        parent: &nacre_store::Manifest,
        child: &nacre_store::Manifest,
        workspace: u128,
    ) -> std::result::Result<Option<BountyTagCheck>, Unscored> {
        let Some(id) = self.bounty else {
            return Ok(None);
        };
        let head = self.node.read(Select::Head).map_err(Unscored::Refused)?;
        head.bounty_tag_check(id, parent, child, workspace)
            .map(Some)
            .map_err(Unscored::Refused)
    }
}

/// Scores on an owned pin of the head, taken under the node lock, so the
/// node keeps answering while the panel generates. A failure to take the
/// pin is reported where the panel would have read the head.
pub(in crate::local) struct Pinned<S, D> {
    pin: Result<EditSafetyPin<S, D>>,
    bounty: Option<Result<BountyTagPlan>>,
}

impl<S: CatalogSource + Clone, D: Clone> Pinned<S, D> {
    pub(in crate::local) fn new(
        node: &Coordinator<S, D>,
        head: &ReadPin<'_, D>,
        bounty: Option<Hash>,
    ) -> Self {
        Self {
            pin: node.pin_edit_safety().map_err(read_code),
            bounty: bounty.map(|id| head.bounty_tag_plan(id).map_err(read_code)),
        }
    }

    fn pin(&self) -> Result<&EditSafetyPin<S, D>> {
        self.pin.as_ref().map_err(|code| *code)
    }
}

impl<S: CatalogSource + Clone, D: Clone> Panel for Pinned<S, D> {
    fn safety(
        &self,
        at: At,
        parent: &PinnedVersion,
        child: &nacre_edit::Candidate,
        seed: Hash,
        workspace: u128,
    ) -> std::result::Result<EditSafety, Unscored> {
        let pin = self.pin()?;
        #[cfg(test)]
        panel_hold::scoring();
        pin.score(at, parent, child, seed, workspace)
            .map_err(Unscored::Refused)
    }

    fn bounty(
        &self,
        parent: &nacre_store::Manifest,
        child: &nacre_store::Manifest,
        workspace: u128,
    ) -> std::result::Result<Option<BountyTagCheck>, Unscored> {
        let Some(plan) = &self.bounty else {
            return Ok(None);
        };
        let plan = plan.as_ref().map_err(|code| *code)?;
        self.pin()?
            .bounty_tag_check(plan, parent, child, workspace)
            .map(Some)
            .map_err(Unscored::Refused)
    }
}

/// A test holds a check as its local panel starts scoring on the owned
/// pin, to show what the node serves meanwhile. The hold is armed for the
/// calling thread only, so checks of concurrent tests are not held.
#[cfg(test)]
pub(in crate::local) mod panel_hold {
    use std::{cell::RefCell, sync::mpsc};

    thread_local! {
        static HOLD: RefCell<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>> =
            const { RefCell::new(None) };
    }

    /// Hold the next pinned panel scored on this thread: `started`
    /// receives once it scores, and it continues once `resume` sends.
    pub(in crate::local) fn next() -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (started, scoring) = mpsc::channel();
        let (resume, resumed) = mpsc::channel();
        HOLD.with_borrow_mut(|hold| *hold = Some((started, resumed)));
        (scoring, resume)
    }

    pub(super) fn scoring() {
        if let Some((started, resume)) = HOLD.with_borrow_mut(Option::take) {
            let _ = started.send(());
            let _ = resume.recv();
        }
    }
}

/// The node owner supplies the exact checked landing state and all touches
/// since A, including restored values. This is separate from previewing A.
enum Application<'a> {
    Preview {
        minimum: u128,
    },
    Opening {
        minimum: u128,
        limits: &'a Limits,
        forward: ForwardTerms,
        evidence: Option<&'a MeasureEdit<'a>>,
    },
    Landing {
        parent: &'a PinnedVersion,
        limits: &'a Limits,
        forward: ForwardTerms,
        minimum: u128,
        intervening_structure: bool,
        writes: Vec<RegionBinding>,
        reads: Vec<RegionBinding>,
    },
}

impl<'a> Application<'a> {
    fn limits(&self, frozen: &'a Limits) -> &'a Limits {
        match self {
            Self::Preview { .. } => frozen,
            Self::Opening { limits, .. } | Self::Landing { limits, .. } => limits,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Refusal {
    Invalid(&'static str),
    Local(Code),
}

impl From<Code> for Refusal {
    fn from(error: Code) -> Self {
        Self::Local(error)
    }
}

impl From<nacre_edit::Error> for Refusal {
    fn from(error: nacre_edit::Error) -> Self {
        use nacre_edit::Error::*;
        match error {
            Invalid(reason) | Stale(reason) => Self::Invalid(reason),
            Limit("encoded bytes" | "payload bytes") => Self::Local(Code::TooLarge),
            Limit("allocation" | "host index") => Self::Local(Code::LimitExceeded),
            Limit(reason) => Self::Invalid(reason),
            Encoding(_) => Self::Invalid("payload encoding"),
            Io(_) => Self::Local(Code::Unavailable),
            Store(error) => Self::from(error),
        }
    }
}

impl From<nacre_store::Error> for Refusal {
    fn from(error: nacre_store::Error) -> Self {
        match error {
            nacre_store::Error::Allocation(_)
            | nacre_store::Error::Capacity { .. }
            | nacre_store::Error::Limit("allocation" | "host index") => {
                Self::Local(Code::LimitExceeded)
            }
            nacre_store::Error::Unavailable(_) => Self::Local(Code::MissingData),
            nacre_store::Error::Io(error) if error.kind() == io::ErrorKind::NotFound => {
                Self::Local(Code::MissingData)
            }
            nacre_store::Error::Io(_) => Self::Local(Code::Unavailable),
            nacre_store::Error::Limit(reason) | nacre_store::Error::Invalid(reason) => {
                Self::Invalid(reason)
            }
            _ => Self::Invalid("model layout or field"),
        }
    }
}

type Assessment<T> = std::result::Result<T, Refusal>;

type MeasureEdit<'a> = dyn Fn(&PinnedVersion, &nacre_edit::Candidate, u128, &mut Allowance) -> Result<EditEvidence>
    + 'a;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct EditEvidence {
    safety: EditSafety,
    bounty: Option<BountyTagCheck>,
    seed: Hash,
    floor: u128,
    z_score: u128,
}

impl EditEvidence {
    fn fields(self, price: nacre_edit::EditPrice) -> impl Iterator<Item = (String, Value)> {
        use crate::local::{daemon::object, human_tx::safety::hash_value};

        let number = |value: u128| Value::String(value.to_string());
        [
            (
                "size".into(),
                object([
                    ("parent_cells", number(price.size)),
                    ("child_cells", number(price.candidate_size)),
                    ("credit", number(u128::from(price.credit.credit))),
                    ("charge", number(u128::from(price.charge))),
                    ("floor", number(self.floor)),
                    ("z_score", number(self.z_score)),
                ]),
            ),
            (
                "safety".into(),
                object([
                    ("child", hash_value(self.safety.child)),
                    (
                        "open_since",
                        self.safety
                            .open_since
                            .map_or(Value::Null, |height| number(u128::from(height))),
                    ),
                    ("tests", number(u128::from(self.safety.tests))),
                    ("covered", number(u128::from(self.safety.covered))),
                    ("outstanding", number(u128::from(self.safety.outstanding))),
                    ("permanent_pass", Value::Bool(self.safety.permanent_pass)),
                    ("guards_pass", Value::Bool(self.safety.guards_pass)),
                ]),
            ),
        ]
        .into_iter()
        .chain(self.bounty.map(|bounty| {
            (
                "bounty".into(),
                object([
                    ("id", hash_value(bounty.id)),
                    ("record", hash_value(bounty.record)),
                    ("landing", number(bounty.landing.into())),
                    ("work", number(bounty.work)),
                    ("compatible", Value::Bool(bounty.compatible)),
                    ("eligible", Value::Bool(bounty.eligible)),
                ]),
            )
        }))
    }
}

/// A stored application predating the local panel cannot authorize filing.
pub(in crate::local) fn filing_evidence(verdict: &Value) -> bool {
    let Some(safety) = verdict.get("safety") else {
        return false;
    };
    let count = |key| {
        safety
            .get(key)
            .and_then(Value::as_str)
            .and_then(|value| value.parse::<u64>().ok())
    };
    verdict.get("size").is_some()
        && safety.get("permanent_pass") == Some(&Value::Bool(true))
        && safety.get("guards_pass") == Some(&Value::Bool(true))
        && count("tests")
            .zip(count("covered"))
            .is_some_and(|(tests, covered)| EditSafety::coverage_fits(tests, covered))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Charge {
    resource: ResourceCharge,
    price: nacre_edit::EditPrice,
    model: Hash,
    forward: u128,
    post_decay: u128,
    worst_panel_fits: bool,
    workspace_floor: u128,
    overlay_bytes: u128,
    growth: Option<growth::Projection>,
    evidence: Option<EditEvidence>,
}

fn assess(
    anchor: &PinnedVersion,
    terms: &Terms,
    bytes: &[u8],
    declaration: Option<&Declaration>,
    application: Application<'_>,
    allowance: &mut Allowance,
    mut reviewed: impl FnMut(Input) -> Option<ReviewedInput>,
) -> Assessment<Charge> {
    let len = u64::try_from(bytes.len()).map_err(|_| Code::LimitExceeded)?;
    let frozen = &terms.frozen;
    payload_size(len, frozen, 0, 0)?;
    payload_size(len, application.limits(frozen), 0, 0)?;
    allowance.read(len)?;
    let payload = EditPayload::read_sized(bytes, len, frozen)?;
    // The local check consults the review index only. It never follows a
    // locator, contacts a trainer or evaluates the recipe's probes.
    let recipe = &payload.recipe;
    let probes = recipe
        .probes
        .iter()
        .map(|probe| Input::Probe(probe.result_hash));
    let data = recipe
        .data
        .iter()
        .map(|data| Input::Data(data.content_hash));
    let log = recipe.method.starts_with("log/").then(|| {
        Input::RecipeLog(
            recipe.settings[..32]
                .try_into()
                .expect("checked log prefix"),
        )
    });
    let at = At::from(terms.context.anchor);
    for input in probes.chain(data).chain(log) {
        allowance.check_input(input, at, frozen.ref_bytes, &mut reviewed)?;
    }

    allowance.read(len)?;
    let footprint = nacre_work::replay_edit_footprint_sized(
        anchor,
        terms.context,
        bytes,
        len,
        terms.selector,
        frozen,
    )?;
    if declaration.is_some_and(|expected| expected != footprint.declaration()) {
        return Err(Refusal::Invalid("payload declaration mismatch"));
    }
    // The shared declaration checker accepts historical selectors. Grow is
    // specific to selector 7 and manifest 2, even before materialization.
    if footprint
        .declaration()
        .changes
        .iter()
        .any(|change| matches!(change, nacre_edit::Change::Grow { .. }))
        && (terms.selector != nacre_edit::D21D_EDIT_DEFINITION
            || anchor.manifest().format() != 2
            || anchor.manifest().config().profile != Profile::Nacre)
    {
        return Err(Refusal::Invalid("Grow definition"));
    }
    let measure = match &application {
        Application::Opening { evidence, .. } => *evidence,
        _ => None,
    };
    let (parent, live, forward) = match &application {
        Application::Preview { .. } => (anchor, frozen, terms.forward),
        Application::Opening {
            limits, forward, ..
        } => (anchor, *limits, *forward),
        Application::Landing {
            parent,
            limits,
            forward,
            ..
        } => (*parent, *limits, *forward),
    };
    let structural = check_growth(parent.manifest(), &footprint, terms.capacity, live, forward)?;
    let metadata = structural
        .as_ref()
        .map_or(parent.manifest().stats().encoded_bytes, |(plan, _)| {
            plan.layout().stats().encoded_bytes
        });
    let scratch = u128::from(len)
        .checked_add(footprint.charge().bytes)
        .and_then(|bytes| bytes.checked_add(parent.manifest().stats().encoded_bytes))
        .and_then(|bytes| bytes.checked_add(metadata))
        .ok_or(Code::LimitExceeded)?;
    allowance.fit(scratch)?;

    // Build the same private overlay used by ordinary settlement. No store
    // has been opened for writes and the candidate is dropped after pricing.
    let mut locks = AdmissionLocks::new(terms.context, *frozen)?;
    let admitted = locks
        .admit(footprint)?
        .ok_or(Refusal::Invalid("declaration conflict"))?;
    let prefix = match application {
        Application::Preview { minimum } | Application::Opening { minimum, .. } => Prefix::new(
            anchor,
            terms.context,
            terms.context.first_inclusion,
            *live,
            minimum,
        )?,
        Application::Landing {
            parent,
            minimum,
            intervening_structure,
            writes,
            reads,
            ..
        } => Prefix::from_live_parent(
            anchor,
            parent,
            terms.context,
            *live,
            minimum,
            intervening_structure,
            writes,
        )?
        .with_intervening_reads(reads),
    };
    allowance.read(len)?;
    let candidate = prefix.apply(&admitted, &payload)?;
    let usage = candidate.usage();
    let footprint = admitted.checked();
    let positions = candidate.charge().positions()?;
    let before = parent.manifest().config();
    let after = candidate.manifest().config();
    // The shared endpoint price of registration and landing: p(X) with 8 A(X)
    // and the 4 A(X) test reserve under the founding rules.
    let price = |config| {
        endpoint_price(config, forward.safety).map_err(|_| Refusal::Invalid("endpoint price"))
    };
    let (price_before, price_after) = (price(before)?, price(after)?);
    let (panel_before, panel_after) = (price_before.panel, price_after.panel);
    let service = after.service_work().map_err(nacre_store::Error::from)?;
    let historical = live.historical_job_work;
    let work = work_charge(&[panel_before, panel_after], positions)
        .map_err(|_| Refusal::Invalid("work arithmetic"))?;
    // The actual panel is unavailable for a pre-registration check. Report
    // the worst-panel work reservation independently of local scratch use.
    let forward_work = price_after
        .forward(historical, service)
        .map_err(|_| Refusal::Invalid("forward work arithmetic"))?;
    let resource = ResourceCharge {
        cells: usage.destination_cells,
        source_cells: usage.max_source_cells,
        structural_cells: footprint.structural_cells(),
        rank: usage.max_rank,
        operations: usage.operations,
        uses: footprint.declaration().uses.len() as u128,
        declaration_bytes: footprint.encoded_bytes(),
        values: usage.values,
        positions,
        chunk_bytes: candidate.charge().bytes,
        products: usage.products,
        payload_bytes: usage.bytes,
        work,
    };
    let growth = if structural.as_ref().is_some_and(|(_, grows)| *grows) {
        Some(growth::Projection::new(
            parent.manifest(),
            candidate.manifest(),
            (panel_before, price_after, service),
            &resource,
            terms,
        )?)
    } else {
        None
    };
    let evidence = measure
        .map(|measure| measure(parent, &candidate, scratch, allowance))
        .transpose()?;
    Ok(Charge {
        resource,
        price: candidate.price(),
        model: candidate.manifest().model_hash(),
        forward: forward_work,
        post_decay: price_after
            .forward(service, service)
            .map_err(|_| Refusal::Invalid("post-decay work arithmetic"))?,
        worst_panel_fits: work <= live.score_budget,
        workspace_floor: scratch,
        overlay_bytes: candidate.retained_overlay_bytes(),
        growth,
        evidence,
    })
}

fn check_growth(
    before: &nacre_store::Manifest,
    footprint: &CheckedDeclaration,
    capacity: CapacityParameters,
    live: &Limits,
    forward: ForwardTerms,
) -> Assessment<Option<(StructuralPlan, bool)>> {
    let declaration = footprint.declaration();
    if declaration.changes.is_empty() {
        return Ok(None);
    }
    let changes = declaration
        .changes
        .iter()
        .map(|change| change.store_change())
        .collect::<nacre_edit::Result<Vec<_>>>()?;
    let plan = StructuralPlan::preflight_batch(before, &changes, live.structural_cells)?;
    let grows = changes.iter().any(|change| change.requires_write());
    if grows {
        check_grown_layout(plan.layout(), capacity, live, forward)?;
    }
    Ok(Some((plan, grows)))
}

/// The landing's forward check of a grown layout X within the landing
/// ceiling `live.score_budget`: `2p(X)+4A(X)+1073741824+V'` and 3B' on the
/// shared endpoint price, then the one-unit post-decay floor on that price.
fn check_grown_layout(
    layout: &ShapeMap,
    capacity: CapacityParameters,
    live: &Limits,
    forward: ForwardTerms,
) -> Assessment<()> {
    let checked = forward
        .check(live.score_budget, layout.config(), live.historical_job_work)
        .map_err(|error| match error {
            nacre_codec::Error::InvalidValue("forward capacity") => {
                Refusal::Invalid("forward service reserve")
            }
            _ => Refusal::Invalid("forward work arithmetic"),
        })?;
    check_after_decay(
        capacity,
        checked.price,
        nacre_rules::capacity::Maxima {
            service: checked.service,
            job: forward.standalone.max(checked.price.single),
        },
        shortest_field(layout)?,
        live.text_bytes,
    )
    .map_err(|_| Refusal::Invalid("one-unit post-decay floor"))?;
    Ok(())
}

fn shortest_field(layout: &ShapeMap) -> Assessment<u128> {
    let mut shortest = None;
    for (name, geometry) in layout.geometries() {
        if geometry.shape().len() == 1 && !name.ends_with(".mlp.gate.e_score_correction_bias") {
            let bytes = 4 * geometry.chunk_elements(geometry.chunk_count() - 1)? as u128;
            shortest = Some(shortest.map_or(bytes, |previous: u128| previous.min(bytes)));
        }
    }
    shortest.ok_or(Refusal::Invalid("no editable rank-one field"))
}

enum Verdict {
    Valid(Box<Charge>),
    Invalid(&'static str),
}

struct EncodedVerdict {
    bytes: u64,
    raw: Vec<u8>,
}

impl Verdict {
    fn from_assessment(assessment: Assessment<Charge>) -> Result<Self> {
        match assessment {
            Ok(charge) => Ok(Self::Valid(Box::new(charge))),
            Err(Refusal::Invalid(detail)) => Ok(Self::Invalid(detail)),
            Err(Refusal::Local(code)) => Err(code),
        }
    }

    fn encode(
        &self,
        at: Value,
        available_bytes: u64,
        growth: Option<Value>,
    ) -> Result<EncodedVerdict> {
        let (valid, mut detail) = match self {
            Self::Valid(charge) => {
                let r = charge.resource;
                (
                    true,
                    format!(
                        "Private application verified. Payload bytes {}. Declaration bytes {}. Operations {}. Uses {}. Destination cells {}. Maximum source cells {}. Structural cells {}. F values {}. Rank {}. Products {}. Positions {}. Raw chunk bytes {}. Worst-panel work {}. Worst-panel work fits score allowance {}. Forward reserve {}. One-unit forward floor {}. Logical workspace floor bytes {}. Retained overlay bytes {}.",
                        r.payload_bytes,
                        r.declaration_bytes,
                        r.operations,
                        r.uses,
                        r.cells,
                        r.source_cells,
                        r.structural_cells,
                        r.values,
                        r.rank,
                        r.products,
                        r.positions,
                        r.chunk_bytes,
                        r.work,
                        charge.worst_panel_fits,
                        charge.forward,
                        charge.post_decay,
                        charge.workspace_floor,
                        charge.overlay_bytes,
                    ),
                )
            }
            Self::Invalid(detail) => (false, (*detail).into()),
        };
        let mut fields: std::collections::BTreeMap<_, _> =
            [("at".into(), at), ("valid".into(), Value::Bool(valid))].into();
        if let Some(growth) = growth {
            fields.insert("growth".into(), growth);
        }
        if let Self::Valid(charge) = self
            && let Some(evidence) = charge.evidence
        {
            use std::fmt::Write as _;
            write!(
                detail,
                " Local panel seed {}.",
                blake3::Hash::from_bytes(evidence.seed).to_hex()
            )
            .map_err(|_| Code::Internal)?;
            fields.extend(evidence.fields(charge.price));
        }
        fields.insert("detail".into(), Value::String(detail));
        let value = Value::Object(fields);
        #[derive(Default)]
        struct Extent(usize);
        impl io::Write for Extent {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0 = self
                    .0
                    .checked_add(bytes.len())
                    .ok_or(io::ErrorKind::FileTooLarge)?;
                check_size(self.0).map_err(|_| io::ErrorKind::FileTooLarge)?;
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut extent = Extent::default();
        write_value(&mut extent, &value, 0).map_err(|error| match error.kind() {
            io::ErrorKind::FileTooLarge => Code::TooLarge,
            _ => Code::Internal,
        })?;
        let bytes = u64::try_from(extent.0).map_err(|_| Code::TooLarge)?;
        if bytes > available_bytes {
            return Err(Code::LimitExceeded);
        }
        let raw = encode_document(&value, VERDICT)?;
        if raw.len() != extent.0 {
            return Err(Code::Internal);
        }
        Ok(EncodedVerdict { bytes, raw })
    }
}

#[cfg(test)]
mod verdict_tests {
    use super::*;
    use crate::local::codec::decode_document;
    use std::collections::BTreeMap;

    #[test]
    fn filing_requires_passing_guards_and_parent_coverage() {
        use crate::local::daemon::object;

        let price = nacre_edit::EditPrice::new(1, 1, 1, 1, nacre_edit::GrowthRate::NONE).unwrap();
        let base = EditSafety {
            child: [1; 32],
            open_since: None,
            tests: 5,
            covered: 1,
            outstanding: 0,
            permanent_pass: true,
            guards_pass: true,
        };
        assert!(!filing_evidence(&object([("valid", Value::Bool(true))])));
        for (safety, allowed) in [
            (base, true),
            (EditSafety { covered: 0, ..base }, false),
            (
                EditSafety {
                    guards_pass: false,
                    ..base
                },
                false,
            ),
            (
                EditSafety {
                    permanent_pass: false,
                    ..base
                },
                false,
            ),
        ] {
            let evidence = EditEvidence {
                safety,
                bounty: None,
                seed: [2; 32],
                floor: 4295,
                z_score: 8,
            };
            let mut fields = evidence.fields(price).collect::<BTreeMap<_, _>>();
            fields.insert("valid".into(), Value::Bool(true));
            assert_eq!(filing_evidence(&Value::Object(fields)), allowed);
            assert_eq!(safety.allows_filing(), allowed);
        }
    }

    #[test]
    fn pilot_local_check_verdict_codec() {
        let at = decode_document(
            br#"{"network":0,"fork":0,"height":"0","block_id":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
            "At",
        )
        .unwrap();
        let charge = Charge {
            resource: ResourceCharge::default(),
            price: nacre_edit::EditPrice::new(1, 1, 1, 1, nacre_edit::GrowthRate::NONE).unwrap(),
            model: [0; 32],
            forward: 0,
            post_decay: 0,
            worst_panel_fits: true,
            workspace_floor: 0,
            overlay_bytes: 0,
            growth: None,
            evidence: None,
        };
        for (assessment, valid) in [
            (Ok(charge), true),
            (Err(Refusal::Invalid("payload declaration mismatch")), false),
        ] {
            let verdict = Verdict::from_assessment(assessment).unwrap();
            let raw = verdict.encode(at.clone(), u64::MAX, None).unwrap().raw;
            let bytes = raw.len() as u64;
            assert_eq!(
                verdict.encode(at.clone(), bytes - 1, None).err(),
                Some(Code::LimitExceeded)
            );
            for available in [bytes, bytes + 1] {
                assert_eq!(
                    verdict.encode(at.clone(), available, None).unwrap().raw,
                    raw
                );
            }
            let decoded = decode_document(&raw, VERDICT).unwrap();
            assert_eq!(decoded.get("at"), Some(&at));
            assert_eq!(decoded.get("valid"), Some(&Value::Bool(valid)));
        }
        for code in [Code::PermissionDenied, Code::MissingData, Code::Unavailable] {
            assert_eq!(Verdict::from_assessment(Err(code.into())).err(), Some(code));
        }
    }
}

pub(crate) struct PendingVerdict {
    source: Source,
    reference: Reference,
    terms: Terms,
    previewed_head: BranchSnapshot,
    verdict: Verdict,
    tips: u128,
}

#[cfg(test)]
pub(crate) struct PublishedVerdict {
    binding: super::Binding,
    payload: Reference,
    reference: Reference,
}

impl PendingVerdict {
    fn encode<S: CatalogSource, D: Clone>(
        &self,
        node: &Coordinator<S, D>,
        access: Access<'_>,
        allowance: &Allowance,
    ) -> Result<EncodedVerdict> {
        self.source.publish(node, access, |pin| {
            // A worker can finish after an append on the same lineage.
            // Its resource assessment belongs to the head it previewed.
            let head = self.terms.live_head(node)?;
            if head.snapshot() != self.previewed_head {
                return Err(Code::StaleReference);
            }
            let growth = match &self.verdict {
                Verdict::Valid(charge) => charge
                    .growth
                    .map(|growth| growth.value(&head, charge.model, self.tips))
                    .transpose()?,
                Verdict::Invalid(_) => None,
            };
            self.verdict
                .encode(branch::at_value(pin.at()), allowance.verdict_bytes, growth)
        })
    }

    /// The caller serializes this with branch updates. The output lives in
    /// the private checked-object domain and uses the existing Verdict codec.
    #[cfg(test)]
    pub(crate) fn publish<S: CatalogSource, D: Clone>(
        self,
        node: &Coordinator<S, D>,
        access: Access<'_>,
        objects: &mut ObjectStore,
        allowance: &Allowance,
    ) -> Result<PublishedVerdict> {
        let encoded = self.encode(node, access, allowance)?;
        self.source.publish(node, access, |pin| {
            let reference = objects.scoped(access.principal, pin, None).publish(
                VERDICT,
                encoded.bytes,
                &mut encoded.raw.as_slice(),
            )?;
            Ok(PublishedVerdict {
                binding: self.source.binding().clone(),
                payload: self.reference,
                reference,
            })
        })
    }
}

#[cfg(test)]
impl PublishedVerdict {
    pub(crate) fn reopen<S: CatalogSource, D: Clone>(
        &self,
        node: &Coordinator<S, D>,
        access: Access<'_>,
        payload: Reference,
        objects: &mut ObjectStore,
        bytes: u64,
    ) -> Result<Value> {
        let pin = self.binding.revalidate(node, access)?;
        if payload != self.payload {
            return Err(Code::StaleReference);
        }
        if bytes < self.reference.bytes() {
            return Err(Code::LimitExceeded);
        }
        let scope = objects.scoped(access.principal, &pin, None);
        let object = scope.resolve(VERDICT, self.reference)?;
        let mut raw = Vec::new();
        object.copy_to(&mut raw)?;
        let mut hash = api_hasher(VERDICT);
        hash.update(&raw);
        let result = decode_document(&raw, VERDICT)?;
        if hash.finalize() != self.reference.id()
            || result.get("at") != Some(&branch::at_value(pin.at()))
        {
            return Err(Verify::VerdictBinding.refuse());
        }
        Ok(result)
    }
}

#[path = "check/node.rs"]
pub(in crate::local) mod node;

pub(in crate::local) mod operation {
    use std::{any::Any, collections::BTreeMap};

    use super::*;
    use crate::local::{
        admit::{
            Admission, Attempt, Authorized, Caller, Check as AdmissionCheck, Effect, Hosting,
            Identity, JobBinding, Policy,
        },
        auth::{GrantId as HandleId, Invoker},
        codec::OperationCodec,
        jobs::{Caps, CheckInput, Jobs},
        journal::Debit,
        registry::Start,
        spend::{Limits as GrantLimits, Training},
        units::{BudgetExpiry, WorkHeight},
    };

    type Model = dyn Fn(&Release) -> Result<Option<Arc<PinnedVersion>>> + Send;
    type LimitsFor = dyn Fn(Access<'_>) -> Result<(super::super::Allowance, Allowance)> + Send;
    type GrantReview = dyn Fn(Invoker<'_>, At) -> Result<(Hash, GrantLimits)> + Send;

    pub(crate) struct Owner(Box<dyn Host>);

    pub(crate) struct Inputs {
        pub pool: Pool,
        pub jobs: Jobs,
        pub rules: RuleSet,
        pub formats: Formats,
        pub approvals: Arc<diagnostics::Approvals>,
        pub review_grant: Box<GrantReview>,
    }

    struct Store<S, D> {
        node: Coordinator<S, D>,
        inputs: Inputs,
        model: Box<Model>,
        limits: Box<LimitsFor>,
    }

    #[derive(Eq, PartialEq)]
    pub(crate) struct Intent {
        principal: Box<str>,
        binding: JobBinding,
        at: At,
        snapshot: BranchSnapshot,
        reference: Reference,
        proposed_tips: u128,
        caps: Caps,
        resume: bool,
    }

    struct Saved {
        binding: JobBinding,
        caps: Caps,
        at: At,
        snapshot: BranchSnapshot,
        input: CheckInput,
    }

    trait Host: Any + Send {
        fn point(&self, select: Select) -> Result<(At, BranchSnapshot)>;
        fn recheck(&self, plan: &Intent) -> Result<()>;
        fn grant(&self, invoking: Invoker<'_>, at: At) -> Result<(Hash, GrantLimits)>;
        fn saved(&self, principal: &str, id: Hash) -> Result<Saved>;
        fn queue(&mut self, plan: &Intent) -> Result<()>;
        fn check(&mut self, plan: &Intent) -> Result<()>;
    }

    impl Owner {
        pub(crate) fn new<S, D>(
            node: Coordinator<S, D>,
            inputs: Inputs,
            model: impl Fn(&Release) -> Result<Option<Arc<PinnedVersion>>> + Send + 'static,
            limits: impl Fn(Access<'_>) -> Result<(super::super::Allowance, Allowance)> + Send + 'static,
        ) -> Self
        where
            S: CatalogSource + Send + 'static,
            D: Clone + Send + Sync + 'static,
        {
            Self(Box::new(Store {
                node,
                inputs,
                model: Box::new(model),
                limits: Box::new(limits),
            }))
        }

        #[cfg(test)]
        pub(super) fn stores_mut<S: 'static, D: 'static>(
            &mut self,
        ) -> (&mut Coordinator<S, D>, &mut Jobs) {
            let store = (&mut *self.0 as &mut dyn Any)
                .downcast_mut::<Store<S, D>>()
                .unwrap();
            (&mut store.node, &mut store.inputs.jobs)
        }
    }

    impl Policy for Owner {
        type Intent = Intent;
        type HumanReview = ();

        fn height(&self) -> Result<WorkHeight> {
            Ok(WorkHeight::new(
                self.0.point(Select::Height(0))?.1.head.height,
            ))
        }

        fn training(
            &self,
            check: &AdmissionCheck<'_, (), Intent>,
        ) -> Result<Authorized<Intent, Training>> {
            if check.operation != WORK_CHECK_LOCAL
                || !matches!(
                    check.attempt,
                    Attempt::Work {
                        kind: Effect::Work,
                        ..
                    }
                )
            {
                return Err(Code::PermissionDenied);
            }
            let selector = select(check.input.get("source").ok_or(Code::InvalidArgument)?)?;
            let reference = Reference::from_value(
                check.input.get("payload").ok_or(Code::InvalidArgument)?,
                "EditPayload",
            )?;
            let proposed_tips = proposed_tips(check.input)?;
            let (invoking, saved) = match check.identity {
                Identity::Scoped { invoking, .. } => (*invoking, None),
                Identity::Job {
                    invoking, binding, ..
                } => {
                    let saved = self.0.saved(invoking.principal, binding.id)?;
                    if saved.binding != *binding
                        || selector != Select::At(saved.at)
                        || reference != saved.input.payload
                        || proposed_tips != saved.input.proposed_tips
                    {
                        return Err(Code::StaleReference);
                    }
                    (*invoking, Some(saved))
                }
                Identity::Human(_) => return Err(Code::PermissionDenied),
            };
            let (at, snapshot) = if let Some(saved) = &saved {
                (saved.at, saved.snapshot)
            } else if let Some(plan) = check.pinned {
                self.0.recheck(plan)?;
                (plan.at, plan.snapshot)
            } else {
                self.0.point(selector)?
            };
            let domain = (check.net.network_id(), check.net.fork_id());
            if (at.network, at.fork) != domain
                || (snapshot.head.network, snapshot.head.fork) != domain
            {
                return Err(Code::WrongBranch);
            }
            let (account, mut limits) = self.0.grant(invoking, at)?;
            let (binding, caps) = if let Some(saved) = &saved {
                if saved.binding.grant != Some(limits.grant) {
                    return Err(Code::PermissionDenied);
                }
                limits.caps.requests = limits.caps.requests.min(saved.caps.requests);
                if let Some(end) = saved.caps.expiry {
                    let end = limits.expiry.map_or(end, |live| live.0.get().min(end));
                    limits.expiry = Some(BudgetExpiry(WorkHeight::new(end)));
                }
                (saved.binding, saved.caps)
            } else {
                let id = if let Some(plan) = check.pinned {
                    plan.binding.id
                } else {
                    let mut id = [0; 32];
                    getrandom::fill(&mut id).map_err(|_| Code::Unavailable)?;
                    id
                };
                (
                    JobBinding {
                        id,
                        net: check.net,
                        grant: Some(limits.grant),
                        hosting: Hosting::Standalone,
                    },
                    Caps {
                        requests: limits.caps.requests,
                        fee_cap: 0,
                        spend_cap: 0,
                        expiry: limits.expiry.map(|end| end.0.get()),
                    },
                )
            };
            Ok(Authorized {
                intent: Intent {
                    principal: invoking.principal.into(),
                    binding,
                    at,
                    snapshot,
                    reference,
                    proposed_tips,
                    caps,
                    resume: saved.is_some(),
                },
                authority: Training::WorkOnly {
                    account,
                    grant: limits.grant.0,
                },
                limits,
                debit: Debit::default(),
            })
        }
    }

    impl<S: CatalogSource + Send + 'static, D: Clone + Send + Sync + 'static> Host for Store<S, D> {
        fn point(&self, select: Select) -> Result<(At, BranchSnapshot)> {
            let pin = self.node.read(select).map_err(read_code)?;
            Ok((pin.at(), pin.snapshot()))
        }

        fn recheck(&self, plan: &Intent) -> Result<()> {
            self.node
                .read_on(plan.snapshot, Select::At(plan.at))
                .map_err(read_code)?;
            Ok(())
        }

        fn grant(&self, invoking: Invoker<'_>, at: At) -> Result<(Hash, GrantLimits)> {
            (self.inputs.review_grant)(invoking, at)
        }

        fn saved(&self, principal: &str, id: Hash) -> Result<Saved> {
            let (binding, caps, pin, input) =
                self.inputs.jobs.check_input(principal, id, &self.node)?;
            Ok(Saved {
                binding,
                caps,
                at: pin.at(),
                snapshot: pin.snapshot(),
                input,
            })
        }

        fn queue(&mut self, plan: &Intent) -> Result<()> {
            let pin = self
                .node
                .read_on(plan.snapshot, Select::At(plan.at))
                .map_err(read_code)?;
            let terms = Terms::from_pin(&pin, &self.inputs.rules, &self.inputs.formats)?;
            terms.live_head(&self.node)?;
            self.inputs.jobs.with_build_receipt(
                &plan.principal,
                &self.node,
                &pin,
                plan.reference,
                |_, _| Ok(()),
            )?;
            self.inputs.jobs.queue_check(
                (plan.binding, WORK_CHECK_LOCAL),
                &plan.principal,
                &pin,
                plan.caps,
                CheckInput {
                    payload: plan.reference,
                    proposed_tips: plan.proposed_tips,
                },
            )
        }

        fn check(&mut self, plan: &Intent) -> Result<()> {
            let pin = self
                .node
                .read_on(plan.snapshot, Select::At(plan.at))
                .map_err(read_code)?;
            let access = Access {
                principal: &plan.principal,
                operation: WORK_CHECK_LOCAL,
                job: Some(plan.binding.id),
                net: plan.binding.net,
            };
            let (mut source_allowance, mut allowance) = (self.limits)(access)?;
            let available = nacre_host::available_memory().map_err(|_| Code::Unavailable)?;
            // Share the measured headroom with the job spool and other owners.
            allowance.workspace = allowance.workspace.min(available / 8);
            let verdict = self.inputs.jobs.with_build_receipt(
                access.principal,
                &self.node,
                &pin,
                plan.reference,
                |scope, objects| {
                    let source = self.inputs.pool.hold(
                        &pin,
                        access,
                        None,
                        &mut source_allowance,
                        &self.model,
                    )?;
                    let check = Check::from_receipt(
                        &self.node,
                        &source,
                        access,
                        (scope, plan.reference),
                        (&self.inputs.rules, &self.inputs.formats),
                    )?;
                    check.run_live(
                        &self.node,
                        access,
                        objects,
                        (&mut allowance, plan.proposed_tips, None),
                        &self.model,
                        |input| self.inputs.approvals.recipe(source.binding(), input),
                    )
                },
            )?;
            let encoded = verdict.encode(&self.node, access, &allowance)?;
            self.inputs
                .jobs
                .begin_check(access.principal, plan.binding.id)?;
            self.inputs.jobs.finish_scheduled_verdict(
                access.principal,
                plan.binding.id,
                &self.node,
                encoded.bytes,
                &encoded.raw,
            )?;
            Ok(())
        }
    }

    /// The daemon hands a queued job and a live scoped handle back through
    /// admission before doing work. Persisted inputs supply the request.
    pub(crate) fn resume(
        admission: &Admission<Owner>,
        invoking: Invoker<'_>,
        handle: &HandleId,
        id: Hash,
        attempt: Attempt,
    ) -> Result<Value> {
        let saved = admission.update(|_, owner| owner.0.saved(invoking.principal, id))??;
        let raw = OperationCodec::new(WORK_CHECK_LOCAL)?.encode_request(&Value::Object(
            BTreeMap::from([
                (
                    "source".into(),
                    Value::Object(BTreeMap::from([("at".into(), branch::at_value(saved.at))])),
                ),
                ("payload".into(), saved.input.payload.into_value()),
                (
                    "proposed_tips".into(),
                    Value::String(saved.input.proposed_tips.to_string()),
                ),
            ]),
        ))?;
        admission.dispatch(
            Caller::Job {
                invoking,
                handle,
                binding: saved.binding,
            },
            WORK_CHECK_LOCAL,
            &raw,
            attempt,
        )
    }

    pub(in crate::local) fn execute(start: Start<'_>) -> Result<Value> {
        let (owner, plan, _) = start
            .into_owner::<Owner, Intent>()
            .map_err(|_| Code::Unavailable)?;
        if plan.resume {
            owner.0.check(plan)?;
        } else {
            owner.0.queue(plan)?;
        }
        Ok(Value::Object(BTreeMap::from([(
            "job_id".into(),
            Value::String(
                blake3::Hash::from_bytes(plan.binding.id)
                    .to_hex()
                    .to_string(),
            ),
        )])))
    }
}

#[cfg(all(unix, test))]
mod tests {
    use std::{io::Cursor, path::Path, process::Command, time::Instant};

    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    use nacre_edit::{DataRef, Kind, LayerRef, Op, Origin, Probe, Recipe, Region, Span};
    use nacre_replay::{Stage, Traces, fixture_genesis_objects, live_documents, parse_hash};
    use nacre_rules::{GenesisBundle, ParameterTable, PoolCommitments};
    use nacre_store::Store;
    use nacre_work::{
        ScriptAllowance, ScriptObject, ScriptObjectKind, ScriptOrigin, ScriptOutput, ScriptRecord,
        ScriptStep,
    };

    use super::*;
    use crate::{
        agent::{build, runner},
        local::{
            admit::{Admission, Attempt, Caller, Effect, Hosting, JobBinding},
            auth::{Client, Invoker},
            cli::{agent_test_auth, agent_test_handle},
            codec::OperationCodec,
            jobs::{Caps, CheckInput, Jobs, operations::Operations},
            journal::{AttemptId, Budget as RequestBudget, Debit, EffectId, GrantId, Journal},
            registry,
            roots::Root,
            source::tests::{Catalog, Scratch, allowance, node, pinned, pool},
            spend::Limits as GrantLimits,
        },
    };

    const PRINCIPAL: &str = "alice";

    fn payload() -> EditPayload {
        EditPayload {
            kind: Kind::Replace,
            rebase: false,
            operations: vec![Op::Replace {
                dst: Region {
                    tensor_id: 0,
                    slot: None,
                    axes: vec![Span { lo: 0, hi: 1 }; 2],
                },
                values: vec![1.0f32.to_bits()],
            }],
            recipe: Recipe {
                method: "fixture-v1".into(),
                optimizer: "none".into(),
                settings: vec![],
                seed: [0; 32],
                contributor: Origin::Script {
                    builder_id: "fixture-script".into(),
                },
                probes: vec![],
                data: vec![],
            },
        }
    }

    fn budget() -> Allowance {
        Allowance {
            read_bytes: u128::MAX,
            lookups: u64::MAX,
            workspace: 32 << 20,
            verdict_bytes: 4096,
            shortfall: None,
        }
    }

    fn no_input(input: Input) -> Option<ReviewedInput> {
        panic!("unexpected recipe input {input:?}");
    }

    struct Import<'a, D> {
        pin: &'a ReadPin<'a, D>,
        objects: Vec<(build::Object, ScriptObject, &'a [u8])>,
        verified: Option<VerifiedPayload>,
    }

    impl<'a, D> Import<'a, D> {
        fn insert(&mut self, kind: ScriptObjectKind, raw: &'a [u8]) -> ScriptObject {
            let id = match kind {
                ScriptObjectKind::Payload => h(HashContext::EditPayload, raw),
                ScriptObjectKind::Data => {
                    nacre_edit::recipe_input_hash(raw, &self.pin.edit_limits()).unwrap()
                }
                ScriptObjectKind::ProbeResult => {
                    nacre_edit::probe_result_hash(raw, &self.pin.edit_limits()).unwrap()
                }
                _ => {
                    let label = match kind {
                        ScriptObjectKind::Program => "ScriptProgram",
                        ScriptObjectKind::Result => "ScriptResult",
                        ScriptObjectKind::Environment => "ScriptEnvironment",
                        _ => panic!("unexpected script object"),
                    };
                    let mut hasher = api_hasher(label);
                    hasher.update(raw);
                    hasher.finalize()
                }
            };
            let object = ScriptObject {
                id,
                bytes: raw.len() as u64,
                origin: ScriptOrigin::Fixture,
            };
            self.objects
                .push((build::Object::Script(kind), object, raw));
            object
        }
    }

    impl<D> build::Inputs for Import<'_, D> {
        type Reader = Cursor<Vec<u8>>;

        fn check(&self, scope: build::Scope) -> Result<()> {
            scope.check_pin(self.pin)
        }

        fn open(
            &mut self,
            scope: build::Scope,
            kind: build::Object,
            id: Hash,
        ) -> nacre_work::Result<Option<Self::Reader>> {
            scope.check_pin(self.pin).unwrap();
            Ok(self.objects.iter().find_map(|&(found, object, raw)| {
                (found == kind && object.id == id).then(|| Cursor::new(raw.to_vec()))
            }))
        }
    }

    impl<D> build::Store for Import<'_, D> {
        fn publish(&mut self, verified: VerifiedPayload) -> Result<()> {
            build::Inputs::check(self, verified.scope())?;
            assert!(self.verified.replace(verified).is_none());
            Ok(())
        }
    }

    fn import_payload<D>(
        pin: &ReadPin<'_, D>,
        scope: build::Scope,
        version: &PinnedVersion,
        payload: &EditPayload,
        raw: &[u8],
        (data, probes): (&[&[u8]], &[&[u8]]),
    ) -> VerifiedPayload {
        let mut input = Import {
            pin,
            objects: vec![],
            verified: None,
        };
        let program = ScriptRecord {
            release: pin.release(),
            revision: pin.snapshot().revision,
            origin: ScriptOrigin::Fixture,
            program: input.insert(ScriptObjectKind::Program, b"inert program"),
            environment: input.insert(ScriptObjectKind::Environment, b"inert environment"),
            recipe: payload.recipe.clone(),
            data: data
                .iter()
                .map(|raw| input.insert(ScriptObjectKind::Data, raw))
                .collect(),
            probes: probes
                .iter()
                .map(|raw| input.insert(ScriptObjectKind::ProbeResult, raw))
                .collect(),
            order: (0..data.len() as u64)
                .map(ScriptStep::Data)
                .chain((0..probes.len() as u64).map(ScriptStep::Probe))
                .collect(),
        };
        let output = ScriptOutput {
            result: input.insert(ScriptObjectKind::Result, b"inert result"),
            payload: input.insert(ScriptObjectKind::Payload, raw),
        };
        let mut build = build::Build::new(
            scope,
            pin,
            build::Approval::Script {
                version,
                program: &program,
                intended: output,
            },
        )
        .unwrap();
        build
            .complete(
                scope,
                build::Completion::Script {
                    scope,
                    report: runner::Report {
                        cause: runner::Cause::Complete,
                        reached: runner::Resources::default(),
                        elapsed: std::time::Duration::ZERO,
                        cleanup_pending: false,
                    },
                    record: &program,
                    output,
                },
                build::Allowance::Script(&mut ScriptAllowance {
                    log_bytes: u128::MAX,
                    storage_bytes: u128::MAX,
                    reread_bytes: u128::MAX,
                    hash_bytes: u128::MAX,
                    opens: u128::MAX,
                }),
                &mut input,
            )
            .unwrap();
        input.verified.unwrap()
    }

    fn rule_preimages<D>(pin: &ReadPin<'_, D>) -> (RuleSet, Formats) {
        let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
        let documents = live_documents(root).unwrap();
        let objects = fixture_genesis_objects(root).unwrap();
        let lookup = |kind, summary| {
            let id = parse_hash(objects.summary(summary).unwrap().as_str().unwrap()).unwrap();
            objects.get(kind, &id).unwrap().wire()
        };
        let pool =
            PoolCommitments::from_raw(lookup("Pool", "pool"), lookup("Suites", "guards")).unwrap();
        let bundle = GenesisBundle::build(
            pin.release().network,
            pin.genesis().time_ms,
            Profile::NacreTiny,
            &documents,
            pin.parameters(),
            pool,
        )
        .unwrap();
        assert_eq!(&bundle.genesis, pin.genesis());
        (bundle.rules, documents.formats().clone())
    }

    fn refusal<T>(result: Result<T>, expected: Code) {
        assert_eq!(result.err(), Some(expected));
    }

    const LOCAL_CHECK_CASE: &str = "local::source::check::tests::pilot_local_check_end_to_end";
    const LOCAL_CHECK_RESTART: &str = "NACRE_TEST_LOCAL_CHECK_RESTART";
    const CHECK_OPERATIONS: &str =
        r#"["jobs/cancel","jobs/read","jobs/status","work/check-local"]"#;
    const ACTOR: Invoker<'static> = Invoker {
        principal: PRINCIPAL,
        client: Client::Cli,
    };
    const GRANT: GrantId = GrantId([21; 32]);

    fn trace_node(path: &Path, traces: &Traces) -> Coordinator<Catalog> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let genesis = traces.genesis().unwrap();
        let objects = traces.file(Stage::Genesis);
        let raw = |kind, summary| {
            let id = parse_hash(objects.summary(summary).unwrap().as_str().unwrap()).unwrap();
            objects.get(kind, &id).unwrap().wire()
        };
        let pool = PoolCommitments::from_raw(raw("Pool", "pool"), raw("Suites", "guards")).unwrap();
        let parameters = ParameterTable::private_tiny();
        let bundle = GenesisBundle::build(
            genesis.network,
            genesis.time_ms,
            Profile::NacreTiny,
            &live_documents(&root).unwrap(),
            &parameters,
            pool,
        )
        .unwrap();
        assert_eq!(bundle.genesis, genesis);
        let directory =
            std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("profile 0 directory required");
        let tokenizer = Arc::new(nacre_text::Tokenizer::load(Path::new(&directory)).unwrap());
        Coordinator::open(
            path,
            &bundle,
            &parameters,
            tokenizer,
            Catalog(Arc::default()),
            vec![],
            nacre_order::node::Check::All,
        )
        .unwrap()
    }

    fn stage_trace(node: &mut Coordinator<Catalog>, traces: &Traces, height: u64) {
        let stage = Stage::MainOne;
        let row = traces.block(stage, height).unwrap();
        let wire = |kind, id| traces.get(stage, kind, &id).unwrap().wire().to_vec();
        let payloads = row.summary["inputs"]["payloads"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| {
                let id = parse_hash(value.as_str().unwrap()).unwrap();
                (id, wire("EditPayload", id))
            })
            .collect();
        let input = nacre_order::node::BlockInput {
            header: wire("BlockHeader", row.id),
            body: wire("BlockBody", row.body),
            payloads,
        };
        assert_eq!(
            node.stage(input)
                .unwrap_or_else(|error| panic!("stage height {height}: {error:?}")),
            row.id
        );
    }

    fn check_auth(path: &Path, net: Net) -> (Root, crate::local::auth::Auth, String) {
        let (root, mut auth) = agent_test_auth(
            &path.join("data"),
            &path.join("config"),
            net,
            format!(
                r#"{{"version":1,"grants":[{{"principal":"alice","client":"cli","network":{},"fork":{},"operations":{CHECK_OPERATIONS}}}]}}"#,
                net.network_id(), net.fork_id()
            ).as_bytes(),
        );
        let bearer = agent_test_handle(&root, &mut auth, ACTOR, CHECK_OPERATIONS);
        (root, auth, bearer)
    }

    fn verify_job<P: crate::local::admit::Policy<HumanReview = ()> + 'static>(
        admission: &Admission<P>,
        bearer: &str,
        job: &str,
        at: At,
    ) where
        P::Intent: 'static,
    {
        verify_job_result(job, at, |op, raw| {
            admission
                .dispatch(
                    Caller::Bearer {
                        invoking: ACTOR,
                        secret: bearer,
                    },
                    op,
                    raw.as_bytes(),
                    Attempt::Read,
                )
                .unwrap()
        });
    }

    fn verify_job_result(job: &str, at: At, call: impl Fn(&str, String) -> Value) -> u64 {
        let status = call("jobs/status", format!(r#"{{"job_id":"{job}"}}"#));
        assert_eq!(
            status.get("state").and_then(Value::as_str),
            Some("complete")
        );
        assert_eq!(status.get("at"), Some(&branch::at_value(at)));
        let result = Reference::from_value(status.get("result").unwrap(), "Artifact").unwrap();
        let read = |id| {
            let reply = call(
                "jobs/read",
                format!(r#"{{"id":"{id}","offset":"0","length":4096}}"#),
            );
            URL_SAFE_NO_PAD.decode(reply.as_str().unwrap()).unwrap()
        };
        let artifact = read(blake3::Hash::from_bytes(result.id()).to_hex());
        assert_eq!(artifact.len() as u64, result.bytes());
        let artifact = decode_document(&artifact, "Artifact").unwrap();
        assert_eq!(artifact.get("kind").and_then(Value::as_str), Some(VERDICT));
        assert_eq!(artifact.get("parts").and_then(Value::as_str), Some("1"));
        let raw = read(
            blake3::Hash::from_hex(artifact.get("digest").unwrap().as_str().unwrap())
                .unwrap()
                .to_hex(),
        );
        let bytes = raw.len() as u64;
        assert_eq!(
            status.get("total").and_then(Value::as_str),
            Some(bytes.to_string().as_str())
        );
        assert_eq!(status.get("done"), status.get("total"));
        let verdict = decode_document(&raw, VERDICT).unwrap();
        assert_eq!(verdict.get("at"), Some(&branch::at_value(at)));
        assert_eq!(verdict.get("valid"), Some(&Value::Bool(true)));
        assert!(
            verdict
                .get("detail")
                .unwrap()
                .as_str()
                .unwrap()
                .contains("Private application verified")
        );
        bytes
    }

    #[test]
    fn pilot_local_check_job_store_handoff() {
        let scratch = Scratch::new();
        for dir in ["data", "config"] {
            rustix::fs::mkdir(scratch.0.join(dir), rustix::fs::Mode::RWXU).unwrap();
        }
        let node = node(&scratch.0.join("node"), Catalog(Arc::default()));
        let pin = node.read(Select::Head).unwrap();
        let at = pin.at();
        let net = Net::new(at.network, at.fork).unwrap();
        let (root, auth, bearer) = check_auth(&scratch.0, net);
        let mut jobs = Jobs::open(&root).unwrap();
        let raw = Verdict::Invalid("payload declaration mismatch")
            .encode(branch::at_value(at), u64::MAX, None)
            .unwrap();
        let extent = raw.bytes;
        let binding = |byte| JobBinding {
            id: [byte; 32],
            net,
            grant: Some(GRANT),
            hosting: Hosting::Standalone,
        };
        let caps = Caps {
            requests: 1,
            fee_cap: 0,
            spend_cap: 0,
            expiry: None,
        };
        let status = |jobs: &mut Jobs, id, state, error| {
            let value = jobs.status(&auth, ACTOR, &bearer, &node, id).unwrap();
            assert_eq!(value.get("state").and_then(Value::as_str), Some(state));
            assert_eq!(value.get("error").and_then(Value::as_str), error);
            assert_eq!(
                value.get("result") == Some(&Value::Null),
                state != "complete"
            );
        };
        for (byte, total) in [extent - 1, extent, extent + 1].into_iter().enumerate() {
            let job = binding(byte as u8);
            jobs.queue(job, PRINCIPAL, &pin, caps, total, None).unwrap();
            status(&mut jobs, job.id, "queued", None);
            jobs.begin(PRINCIPAL, job.id).unwrap();
            status(&mut jobs, job.id, "running", None);
            let result = jobs.finish_verdict(PRINCIPAL, job.id, &node, &raw.raw);
            if total == extent {
                result.unwrap();
                status(&mut jobs, job.id, "complete", None);
            } else {
                refusal(result, Code::InvalidArgument);
                status(&mut jobs, job.id, "running", None);
            }
        }

        let cancelled = binding(3);
        jobs.queue(cancelled, PRINCIPAL, &pin, caps, extent, None)
            .unwrap();
        assert!(jobs.cancel(PRINCIPAL, cancelled.id).unwrap());
        refusal(jobs.begin(PRINCIPAL, cancelled.id), Code::StaleReference);
        refusal(
            jobs.finish_verdict(PRINCIPAL, cancelled.id, &node, &raw.raw),
            Code::Cancelled,
        );

        let queued = binding(4);
        jobs.queue(queued, PRINCIPAL, &pin, caps, extent, None)
            .unwrap();
        drop(jobs);
        let mut jobs = Jobs::open(&root).unwrap();
        status(&mut jobs, cancelled.id, "cancelled", Some("cancelled"));
        status(&mut jobs, queued.id, "paused", None);
        refusal(jobs.begin(PRINCIPAL, queued.id), Code::StaleReference);
        status(&mut jobs, binding(1).id, "complete", None);
        println!(
            "Verdict extent {extent} bytes. Cancelled job stayed cancelled. Queued job reopened paused."
        );
    }

    const SCHEDULED_CASE: &str = "local::source::check::tests::pilot_local_check_scheduled";
    const FIXTURE_DATA: &[u8] = b"inert data";
    const FIXTURE_PROBE: &[u8] = b"inert probe result";
    const CANCEL_GRANT: GrantId = GrantId([95; 32]);

    fn scheduled_attempt(byte: u8) -> Attempt {
        Attempt::Work {
            id: AttemptId([byte; 32]),
            effect: EffectId([91; 32]),
            kind: Effect::Work,
        }
    }

    fn check_unix<P: crate::local::admit::Policy + 'static>(
        admission: &Admission<P>,
        bearer: &str,
        operation: &str,
        raw: &[u8],
    ) -> Value
    where
        P::Intent: 'static,
    {
        use crate::local::connection::{exchange, serve_one};
        use tokio::{net::UnixStream, runtime::Builder};

        Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let (server, client) = UnixStream::pair().unwrap();
                let path = format!("/v1/{operation}");
                let ((), reply) = tokio::join!(
                    serve_one(admission, server, "localhost", None),
                    exchange(client, &path, bearer, raw),
                );
                let reply = reply.unwrap();
                assert!(
                    reply.status.is_success(),
                    "{operation}: {}",
                    String::from_utf8_lossy(&reply.body)
                );
                OperationCodec::new(operation)
                    .unwrap()
                    .decode_response(&reply.body)
                    .unwrap()
                    .get("data")
                    .unwrap()
                    .clone()
            })
    }

    fn scheduled_limits(grant: GrantId) -> GrantLimits {
        GrantLimits {
            grant,
            caps: RequestBudget {
                requests: 32,
                amounts: Debit::default(),
            },
            expiry: None,
        }
    }

    fn scheduled_review(
        pin: &ReadPin<'_, nacre_exam::Public>,
        limits: &Limits,
    ) -> diagnostics::ReviewedInputs {
        let mut reviewed = diagnostics::ReviewedInputs::new(pin);
        let at = pin.at().height;
        let provenance = Provenance::Reviewed { available_at: at };
        for (input, raw) in [
            (
                Input::Data(nacre_edit::recipe_input_hash(FIXTURE_DATA, limits).unwrap()),
                FIXTURE_DATA,
            ),
            (
                Input::Probe(nacre_edit::probe_result_hash(FIXTURE_PROBE, limits).unwrap()),
                FIXTURE_PROBE,
            ),
        ] {
            let object = diagnostics::RecipeObject {
                bytes: raw.len() as u64,
                available_at: Some(at),
            };
            for denied in [
                Provenance::Unreviewed,
                Provenance::UnseenAudit,
                Provenance::Reviewed {
                    available_at: at + 1,
                },
            ] {
                refusal(
                    reviewed.recipe(denied, input, object, &[]),
                    Code::PermissionDenied,
                );
            }
            reviewed.recipe(provenance, input, object, &[]).unwrap();
            refusal(
                reviewed.recipe(provenance, input, object, &[]),
                Code::InvalidArgument,
            );
        }
        reviewed
    }

    fn scheduled_owner(
        node: Coordinator<Catalog>,
        jobs: Jobs,
        model: Store,
        approvals: diagnostics::Approvals,
        available: Arc<std::sync::atomic::AtomicU64>,
    ) -> operation::Owner {
        let pin = node.read(Select::Head).unwrap();
        let at = pin.at();
        let (rules, formats) = rule_preimages(&pin);
        operation::Owner::new(
            node,
            operation::Inputs {
                pool: pool(1, 64 << 20),
                jobs,
                rules,
                formats,
                approvals: Arc::new(approvals),
                review_grant: Box::new(move |invoking, selected| {
                    if invoking.principal != ACTOR.principal
                        || invoking.client != ACTOR.client
                        || selected != at
                    {
                        return Err(Code::PermissionDenied);
                    }
                    Ok(([24; 32], scheduled_limits(GRANT)))
                }),
            },
            move |wanted| Ok(Some(pinned(&model, *wanted))),
            move |_| {
                Ok((
                    allowance(),
                    Allowance {
                        verdict_bytes: available.load(std::sync::atomic::Ordering::Relaxed),
                        ..budget()
                    },
                ))
            },
        )
    }

    fn scheduled_request(at: At, payload: Reference) -> Vec<u8> {
        OperationCodec::new(WORK_CHECK_LOCAL)
            .unwrap()
            .encode_request(&Value::Object(
                [
                    (
                        "source".into(),
                        Value::Object([("at".into(), branch::at_value(at))].into()),
                    ),
                    ("payload".into(), payload.into_value()),
                ]
                .into(),
            ))
            .unwrap()
    }

    fn check_review_scope(
        node: &Coordinator<Catalog>,
        pin: &ReadPin<'_, nacre_exam::Public>,
        version: &Arc<PinnedVersion>,
        terms: Terms,
        payload: &EditPayload,
    ) {
        use diagnostics::{Approvals, RecipeObject};

        let mut reviewed = scheduled_review(pin, &terms.frozen);
        let provenance = Provenance::Reviewed {
            available_at: pin.at().height,
        };
        let object = |bytes, available_at| RecipeObject {
            bytes,
            available_at,
        };
        let now = Some(pin.at().height);
        // The log's largest object is its grandchild. The index preserves
        // repeated children and accounts for availability through each level.
        let leaf = Input::RecipeLog([31; 32]);
        let nested = Input::RecipeLog([32; 32]);
        let root = Input::RecipeLog([33; 32]);
        let late = Input::RecipeLog([34; 32]);
        let missing = Input::RecipeLog([35; 32]);
        let unavailable = Input::RecipeLog([36; 32]);
        let limit = u64::try_from(terms.frozen.ref_bytes).unwrap();
        refusal(
            reviewed.recipe(provenance, root, object(36, now), &[nested]),
            Code::PermissionDenied,
        );
        reviewed
            .recipe(provenance, leaf, object(limit, now), &[])
            .unwrap();
        reviewed
            .recipe(provenance, late, object(7, Some(pin.at().height + 1)), &[])
            .unwrap();
        reviewed
            .recipe(provenance, missing, object(7, None), &[])
            .unwrap();
        reviewed
            .recipe(provenance, nested, object(68, now), &[leaf, leaf])
            .unwrap();
        reviewed
            .recipe(provenance, root, object(36, now), &[nested])
            .unwrap();
        reviewed
            .recipe(
                provenance,
                unavailable,
                object(100, now),
                &[nested, late, missing],
            )
            .unwrap();
        let mut approvals = Approvals::default();
        approvals.install(PRINCIPAL, reviewed).unwrap();

        let access = Access {
            principal: PRINCIPAL,
            operation: WORK_CHECK_LOCAL,
            job: Some([31; 32]),
            net: Net::new(pin.at().network, pin.at().fork).unwrap(),
        };
        let source = pool(1, 64 << 20)
            .resolve(
                node,
                Select::At(pin.at()),
                access,
                None,
                &mut allowance(),
                |_| Ok(Some(Arc::clone(version))),
            )
            .unwrap();
        let binding = source.binding();
        let assess_recipe =
            |index: &Approvals, binding: &Binding, payload: &EditPayload, lookups| {
                let wire = payload.encode(&terms.frozen).unwrap();
                assess(
                    version,
                    &terms,
                    &wire,
                    None,
                    Application::Preview {
                        minimum: pin.ledger().state().minimum,
                    },
                    &mut Allowance {
                        lookups,
                        ..budget()
                    },
                    |input| index.recipe(binding, input),
                )
            };
        let wrong_principal = Binding {
            principal: "bob".into(),
            ..binding.clone()
        };
        let mut wrong_point = binding.clone();
        wrong_point.release.block_id[0] ^= 1;
        for (index, binding) in [
            (&Approvals::default(), binding),
            (&approvals, &wrong_principal),
            (&approvals, &wrong_point),
        ] {
            assert_eq!(
                assess_recipe(index, binding, payload, 3),
                Err(Code::PermissionDenied.into())
            );
        }

        let with_log = |hash: Hash| {
            let mut payload = payload.clone();
            payload.recipe.method = "log/fixture".into();
            payload.recipe.settings = hash.to_vec();
            payload
        };
        let valid_log = with_log([33; 32]);
        let demand = 3;
        assert_eq!(
            assess_recipe(&approvals, binding, &valid_log, demand - 1),
            Err(Code::LimitExceeded.into())
        );
        assert_eq!(
            assess_recipe(&approvals, binding, &valid_log, demand).unwrap(),
            assess_recipe(&approvals, binding, &valid_log, demand + 1).unwrap(),
        );
        assert_eq!(
            assess_recipe(&approvals, binding, &with_log([36; 32]), demand),
            Err(Code::MissingData.into()),
        );
        assert_eq!(
            assess_recipe(&approvals, binding, &with_log([37; 32]), demand),
            Err(Code::PermissionDenied.into()),
        );
        for bound in [limit - 1, limit, limit + 1] {
            let result = budget().check_input(root, pin.at(), u128::from(bound), &mut |input| {
                approvals.recipe(binding, input)
            });
            assert_eq!(
                result,
                if bound < limit {
                    Err(Refusal::Invalid("recipe input bytes"))
                } else {
                    Ok(())
                }
            );
        }
    }

    fn finish_scheduled_after_restart(path: &Path, traces: &Traces) {
        use std::sync::atomic::{AtomicU64, Ordering};

        let node = trace_node(&path.join("node"), traces);
        let pin = node.read(Select::Head).unwrap();
        let at = pin.at();
        let (root, auth, bearer) = check_auth(path, Net::new(at.network, at.fork).unwrap());
        let handle = auth.resolve_handle(&bearer).unwrap();
        let ids = std::fs::read_to_string(path.join("scheduled")).unwrap();
        let [cancelled, first, exact, surplus]: [Hash; 4] = ids
            .lines()
            .map(|id| *blake3::Hash::from_hex(id).unwrap().as_bytes())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let mut jobs = Jobs::open(&root).unwrap();
        let (binding, _, saved, input) = jobs.check_input(PRINCIPAL, first, &node).unwrap();
        let reference = input.payload;
        assert_eq!(saved.at(), at);
        assert_eq!(saved.snapshot(), pin.snapshot());
        let swap = std::fs::read(path.join("scheduled-swap")).unwrap();
        let swapped = Reference::declared(
            "EditPayload",
            swap.len() as u64,
            h(HashContext::EditPayload, &swap),
        )
        .unwrap();
        assert_ne!(swapped, reference);
        jobs.with_build_receipt(PRINCIPAL, &node, &pin, swapped, |_, _| Ok(()))
            .unwrap();
        let mut approvals = diagnostics::Approvals::default();
        approvals
            .install(PRINCIPAL, scheduled_review(&pin, &pin.edit_limits()))
            .unwrap();
        let available = Arc::new(AtomicU64::new(u64::MAX));
        let owner = scheduled_owner(
            node,
            jobs,
            Store::open(path.join("node/model")).unwrap(),
            approvals,
            Arc::clone(&available),
        );
        let admission = Admission::new(
            auth,
            Journal::open(&root).unwrap(),
            owner,
            Hosting::Standalone,
        );
        refusal(
            operation::resume(&admission, ACTOR, &handle, cancelled, scheduled_attempt(41)),
            Code::Cancelled,
        );
        refusal(
            operation::resume(
                &admission,
                Invoker {
                    principal: "bob",
                    ..ACTOR
                },
                &handle,
                first,
                scheduled_attempt(42),
            ),
            Code::NotFound,
        );
        let wrong_size =
            Reference::declared("EditPayload", reference.bytes() + 1, reference.id()).unwrap();
        let other_point = At {
            height: at.height + 1,
            ..at
        };
        for (selected, input) in [(at, wrong_size), (at, swapped), (other_point, reference)] {
            refusal(
                admission.dispatch(
                    Caller::Job {
                        invoking: ACTOR,
                        handle: &handle,
                        binding,
                    },
                    WORK_CHECK_LOCAL,
                    &scheduled_request(selected, input),
                    scheduled_attempt(43),
                ),
                Code::StaleReference,
            );
        }
        let run = |id, attempt| {
            operation::resume(&admission, ACTOR, &handle, id, scheduled_attempt(attempt))
        };
        let status = |id| {
            admission
                .update(|auth, owner| {
                    let (node, jobs) = owner.stores_mut::<Catalog, nacre_exam::Public>();
                    jobs.status(auth, ACTOR, &bearer, node, id).unwrap()
                })
                .unwrap()
        };
        run(first, 44).unwrap();
        let first = status(first);
        let bytes = first
            .get("total")
            .unwrap()
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert!(bytes > 1);
        available.store(bytes - 1, Ordering::Relaxed);
        refusal(run(exact, 45), Code::LimitExceeded);
        let pending = status(exact);
        assert_eq!(pending.get("state").and_then(Value::as_str), Some("paused"));
        assert_eq!(pending.get("total").and_then(Value::as_str), Some("0"));
        assert_eq!(pending.get("result"), Some(&Value::Null));
        available.store(bytes, Ordering::Relaxed);
        run(exact, 46).unwrap();
        available.store(bytes + 1, Ordering::Relaxed);
        admission
            .update(|_, owner| {
                let (_, jobs) = owner.stores_mut::<Catalog, nacre_exam::Public>();
                jobs.interrupt_before_complete();
            })
            .unwrap();
        refusal(run(surplus, 47), Code::Unavailable);
        drop(admission);

        let node = trace_node(&path.join("node"), traces);
        let pin = node.read(Select::Head).unwrap();
        let (root, auth, bearer) = check_auth(path, Net::new(at.network, at.fork).unwrap());
        let handle = auth.resolve_handle(&bearer).unwrap();
        let mut approvals = diagnostics::Approvals::default();
        approvals
            .install(PRINCIPAL, scheduled_review(&pin, &pin.edit_limits()))
            .unwrap();
        let jobs = Jobs::open(&root).unwrap();
        let (_, _, saved, prepared_input) = jobs.check_input(PRINCIPAL, surplus, &node).unwrap();
        assert_eq!(prepared_input.payload, reference);
        assert_eq!(saved.at(), at);
        let owner = scheduled_owner(
            node,
            jobs,
            Store::open(path.join("node/model")).unwrap(),
            approvals,
            available,
        );
        let admission = Admission::new(
            auth,
            Journal::open(&root).unwrap(),
            owner,
            Hosting::Standalone,
        );
        operation::resume(&admission, ACTOR, &handle, surplus, scheduled_attempt(48)).unwrap();
        for id in [exact, surplus] {
            let other = admission
                .update(|auth, owner| {
                    let (node, jobs) = owner.stores_mut::<Catalog, nacre_exam::Public>();
                    jobs.status(auth, ACTOR, &bearer, node, id).unwrap()
                })
                .unwrap();
            assert_eq!(other.get("result"), first.get("result"));
            assert_eq!(other.get("total"), first.get("total"));
        }
        println!(
            "Scheduled Verdict measured {bytes} bytes and recovered the prepared publication."
        );
    }

    #[test]
    fn pilot_local_check_scheduled() {
        let traces = Traces::load(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap();
        if let Some(path) = std::env::var_os(LOCAL_CHECK_RESTART) {
            finish_scheduled_after_restart(Path::new(&path), &traces);
            return;
        }

        let scratch = Scratch::new();
        for dir in ["data", "config"] {
            rustix::fs::mkdir(scratch.0.join(dir), rustix::fs::Mode::RWXU).unwrap();
        }
        let path = scratch.0.join("node");
        let node = trace_node(&path, &traces);
        let pin = node.read(Select::Head).unwrap();
        let at = pin.at();
        let version_store = Store::open(path.join("model")).unwrap();
        let version = pinned(&version_store, pin.release());
        let (rules, formats) = rule_preimages(&pin);
        let terms = Terms::from_pin(&pin, &rules, &formats).unwrap();
        let mut payload = payload();
        payload.recipe.data.push(DataRef {
            content_hash: nacre_edit::recipe_input_hash(FIXTURE_DATA, &terms.frozen).unwrap(),
            license: "Apache-2.0".into(),
            locator: None,
        });
        payload.recipe.probes.push(Probe {
            name: "fixture".into(),
            config: Vec::new(),
            result_hash: nacre_edit::probe_result_hash(FIXTURE_PROBE, &terms.frozen).unwrap(),
        });
        check_review_scope(&node, &pin, &version, terms, &payload);
        let net = Net::new(at.network, at.fork).unwrap();
        let (root, auth, bearer) = check_auth(&scratch.0, net);
        let mut jobs = Jobs::open(&root).unwrap();
        let binding = JobBinding {
            id: [90; 32],
            net,
            grant: Some(GRANT),
            hosting: Hosting::Standalone,
        };
        let caps = Caps {
            requests: 1,
            fee_cap: 0,
            spend_cap: 0,
            expiry: None,
        };
        let mut build = |binding, payload: &EditPayload| {
            let build_scope = build::Scope::new(
                binding,
                blake3::derive_key("nacre/local/job-principal/v1", PRINCIPAL.as_bytes()),
                &pin,
            )
            .unwrap();
            let raw = payload.encode(&terms.frozen).unwrap();
            let receipt = import_payload(
                &pin,
                build_scope,
                &version,
                payload,
                &raw,
                (&[FIXTURE_DATA], &[FIXTURE_PROBE]),
            );
            let reference = receipt.edit_payload().unwrap();
            jobs.start(binding, PRINCIPAL, &pin, caps, reference.bytes())
                .unwrap();
            jobs.accept_build(
                PRINCIPAL,
                binding,
                &node,
                &pin,
                &receipt,
                &mut Cursor::new(&raw),
            )
            .unwrap();
            (reference, raw)
        };
        let (reference, _) = build(binding, &payload);
        payload.recipe.settings.push(1);
        let (_, swapped) = build(
            JobBinding {
                id: [93; 32],
                ..binding
            },
            &payload,
        );
        std::fs::write(scratch.0.join("scheduled-swap"), swapped).unwrap();

        let proof = Verdict::Invalid("fixture verdict")
            .encode(branch::at_value(at), u64::MAX, None)
            .unwrap();
        for measure in [proof.bytes - 1, proof.bytes, proof.bytes + 1] {
            let bound = JobBinding {
                id: [measure as u8; 32],
                ..binding
            };
            jobs.queue_check(
                bound,
                PRINCIPAL,
                &pin,
                caps,
                CheckInput {
                    payload: reference,
                    proposed_tips: 0,
                },
            )
            .unwrap();
            jobs.begin_check(PRINCIPAL, bound.id).unwrap();
            let result =
                jobs.finish_scheduled_verdict(PRINCIPAL, bound.id, &node, measure, &proof.raw);
            if measure == proof.bytes {
                assert!(result.is_ok());
            } else {
                refusal(result, Code::InvalidArgument);
                let status = jobs.status(&auth, ACTOR, &bearer, &node, bound.id).unwrap();
                assert_eq!(status.get("total").and_then(Value::as_str), Some("0"));
                assert!(jobs.cancel(PRINCIPAL, bound.id).unwrap());
            }
        }

        let owner = scheduled_owner(
            node,
            jobs,
            version_store,
            diagnostics::Approvals::default(),
            Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX)),
        );
        let mut journal = Journal::open(&root).unwrap();
        journal.register_grant(GRANT).unwrap();
        journal.register_grant(CANCEL_GRANT).unwrap();
        let admission = Admission::new(auth, journal, owner, Hosting::Standalone);
        let request = scheduled_request(at, reference);
        let mut ids = Vec::new();
        for _ in 0..4 {
            let reply = check_unix(&admission, &bearer, WORK_CHECK_LOCAL, &request);
            let job = reply.get("job_id").unwrap().as_str().unwrap();
            let id = *blake3::Hash::from_hex(job).unwrap().as_bytes();
            admission
                .update(|auth, owner| {
                    let (node, jobs) = owner.stores_mut::<Catalog, nacre_exam::Public>();
                    let status = jobs.status(auth, ACTOR, &bearer, node, id).unwrap();
                    assert_eq!(status.get("state").and_then(Value::as_str), Some("queued"));
                    assert_eq!(status.get("total").and_then(Value::as_str), Some("0"));
                })
                .unwrap();
            ids.push(job.to_owned());
        }
        let handle = admission
            .update(|auth, _| auth.resolve_handle(&bearer))
            .unwrap()
            .unwrap();
        let pending = *blake3::Hash::from_hex(&ids[1]).unwrap().as_bytes();
        refusal(
            operation::resume(&admission, ACTOR, &handle, pending, scheduled_attempt(40)),
            Code::PermissionDenied,
        );
        drop(admission);

        let controls = || {
            let node = trace_node(&path, &traces);
            let (root, auth, bearer) = check_auth(&scratch.0, net);
            let owner = Operations::hosted(Jobs::open(&root).unwrap(), node, |_, _| {
                Ok(scheduled_limits(CANCEL_GRANT))
            })
            .unwrap();
            (
                Admission::new(
                    auth,
                    Journal::open(&root).unwrap(),
                    owner,
                    Hosting::Standalone,
                ),
                bearer,
            )
        };
        let (admission, bearer) = controls();
        let cancel = format!(r#"{{"job_id":"{}"}}"#, ids[0]);
        let request_status = |job| format!(r#"{{"job_id":"{job}"}}"#);
        let status = check_unix(&admission, &bearer, "jobs/status", cancel.as_bytes());
        assert_eq!(status.get("state").and_then(Value::as_str), Some("paused"));
        let ack = check_unix(&admission, &bearer, "jobs/cancel", cancel.as_bytes());
        assert_eq!(ack.get("accepted"), Some(&Value::Bool(true)));
        drop(admission);
        std::fs::write(scratch.0.join("scheduled"), ids.join("\n")).unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                SCHEDULED_CASE,
                "--exact",
                "--test-threads=1",
                "--format=pretty",
                "--color=never",
                "--show-output",
            ])
            .env(LOCAL_CHECK_RESTART, &scratch.0)
            .output()
            .unwrap();
        let child_output = String::from_utf8_lossy(&child.stdout);
        assert!(
            child.status.success(),
            "{child_output}\n{}",
            String::from_utf8_lossy(&child.stderr)
        );
        assert!(child_output.contains("test result: ok. 1 passed; 0 failed; 0 ignored"));
        let (admission, bearer) = controls();
        let status = check_unix(
            &admission,
            &bearer,
            "jobs/status",
            request_status(&ids[0]).as_bytes(),
        );
        assert_eq!(
            status.get("state").and_then(Value::as_str),
            Some("cancelled")
        );
        let bytes = verify_job_result(&ids[1], at, |op, raw| {
            check_unix(&admission, &bearer, op, raw.as_bytes())
        });
        println!("Verified {bytes} Verdict bytes over a Unix daemon connection after restart.");
    }

    #[test]
    fn pilot_local_check_end_to_end() {
        let traces = Traces::load(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap();
        let improved = traces.height(Stage::MainOne);
        assert!(traces.block(Stage::MainOne, improved).unwrap().improved());
        let height = improved - 1;
        if let Some(path) = std::env::var_os(LOCAL_CHECK_RESTART) {
            let path = Path::new(&path);
            let node = trace_node(&path.join("node"), &traces);
            let at = node.read(Select::Height(height)).unwrap().at();
            assert_eq!(node.read(Select::Head).unwrap().at().height, improved);
            let (root, auth, bearer) = check_auth(path, Net::new(at.network, at.fork).unwrap());
            let owner = Operations::hosted(Jobs::open(&root).unwrap(), node, |_, _| {
                Err(Code::Unavailable)
            })
            .unwrap();
            let admission = Admission::new(
                auth,
                Journal::open(&root).unwrap(),
                owner,
                Hosting::Standalone,
            );
            let job = std::fs::read_to_string(path.join("job")).unwrap();
            verify_job(&admission, &bearer, &job, at);
            return;
        }

        let scratch = Scratch::new();
        for dir in ["data", "config"] {
            rustix::fs::mkdir(scratch.0.join(dir), rustix::fs::Mode::RWXU).unwrap();
        }
        let path = scratch.0.join("node");
        let mut node = trace_node(&path, &traces);
        for height in 1..improved {
            stage_trace(&mut node, &traces, height);
        }
        node.follow([]).unwrap();
        let store = Store::open(path.join("model")).unwrap();
        let pin = node.read(Select::Head).unwrap();
        let at = pin.at();
        let release = pin.release();
        let version = pinned(&store, release);
        let net = Net::new(at.network, at.fork).unwrap();
        let (root, auth, bearer) = check_auth(&scratch.0, net);
        let mut jobs = Jobs::open(&root).unwrap();
        let (rules, formats) = rule_preimages(&pin);
        let terms = Terms::from_pin(&pin, &rules, &formats).unwrap();
        let mut payload = payload();
        let row = traces.block(Stage::MainOne, improved).unwrap();
        let trace_id = parse_hash(row.summary["inputs"]["payloads"][0].as_str().unwrap()).unwrap();
        let trace_payload = EditPayload::decode(
            traces
                .get(Stage::MainOne, "EditPayload", &trace_id)
                .unwrap()
                .wire(),
            &terms.frozen,
        )
        .unwrap();
        let trace_uses = trace_payload
            .declaration(at.height, &terms.frozen)
            .unwrap()
            .uses;
        let (tensor_id, tensor) = version
            .manifest()
            .tensors()
            .iter()
            .enumerate()
            .find(|(ordinal, tensor)| {
                tensor.shape().len() == 2
                    && !trace_uses
                        .iter()
                        .any(|entry| entry.region.tensor_id == *ordinal as u64)
            })
            .unwrap();
        let Op::Replace { dst, .. } = &mut payload.operations[0] else {
            unreachable!()
        };
        dst.tensor_id = tensor_id as u64;
        let raw = payload.encode(&terms.frozen).unwrap();
        let binding = JobBinding {
            id: [22; 32],
            net,
            grant: Some(GRANT),
            hosting: Hosting::Standalone,
        };
        let scope = build::Scope::new(
            binding,
            blake3::derive_key("nacre/local/job-principal/v1", PRINCIPAL.as_bytes()),
            &pin,
        )
        .unwrap();
        let receipt = import_payload(&pin, scope, &version, &payload, &raw, (&[], &[]));
        let reference = receipt.edit_payload().unwrap();
        let caps = Caps {
            requests: 1,
            fee_cap: 0,
            spend_cap: 0,
            expiry: None,
        };
        jobs.start(binding, PRINCIPAL, &pin, caps, raw.len() as u64)
            .unwrap();
        refusal(
            jobs.with_build_receipt(PRINCIPAL, &node, &pin, reference, |_, _| Ok(())),
            Code::NotFound,
        );
        jobs.accept_build(
            PRINCIPAL,
            binding,
            &node,
            &pin,
            &receipt,
            &mut Cursor::new(&raw),
        )
        .unwrap();
        drop(jobs);
        let mut jobs = Jobs::open(&root).unwrap();
        let changed_length =
            Reference::declared("EditPayload", reference.bytes() + 1, reference.id()).unwrap();
        refusal(
            jobs.with_build_receipt(PRINCIPAL, &node, &pin, changed_length, |_, _| Ok(())),
            Code::NotFound,
        );
        refusal(
            jobs.with_build_receipt("bob", &node, &pin, reference, |_, _| Ok(())),
            Code::NotFound,
        );

        let min = pin.ledger().state().minimum;
        let started = Instant::now();
        let (assessment, peak) = measured_workspace(budget().workspace as usize, |_| {
            assess(
                &version,
                &terms,
                &raw,
                None,
                Application::Preview { minimum: min },
                &mut budget(),
                no_input,
            )
        });
        let report = assessment.unwrap();
        let elapsed = started.elapsed();
        let demand = report.workspace_floor as u64;
        for workspace in [demand - 1, demand, demand + 1] {
            let result = assess(
                &version,
                &terms,
                &raw,
                None,
                Application::Preview { minimum: min },
                &mut Allowance {
                    workspace,
                    ..budget()
                },
                no_input,
            );
            assert_eq!(
                result,
                if workspace < demand {
                    Err(Code::LimitExceeded.into())
                } else {
                    Ok(report)
                }
            );
        }
        let measured = nacre_host::available_memory().unwrap();
        println!(
            "fixture payload {} bytes, {} parameter cells, {} usable heap peak bytes, {} logical workspace bytes, {} host available bytes, {} elapsed ns",
            raw.len(),
            version.manifest().stats().parameters,
            peak,
            demand,
            measured,
            elapsed.as_nanos(),
        );
        for capacity in [peak - 1, peak, peak + 1] {
            let workspace = capacity as u64;
            let account = Budget::new(move || {
                Ok(nacre_host::Capacity {
                    parallelism: NonZeroUsize::MIN,
                    available_bytes: workspace,
                    byte_limit: workspace,
                })
            });
            for _ in 0..2 {
                let result = with_workspace(
                    &account,
                    &mut Allowance {
                        workspace,
                        ..budget()
                    },
                    |allowance| {
                        assess(
                            &version,
                            &terms,
                            &raw,
                            None,
                            Application::Preview { minimum: min },
                            allowance,
                            no_input,
                        )
                        .map_err(|error| match error {
                            Refusal::Invalid(_) => Code::InvalidArgument,
                            Refusal::Local(code) => code,
                        })
                    },
                );
                if capacity < peak {
                    refusal(result, Code::LimitExceeded);
                } else {
                    assert_eq!(result.unwrap(), report);
                }
            }
        }

        let mut larger = payload.clone();
        let Op::Replace { dst, values } = &mut larger.operations[0] else {
            unreachable!()
        };
        let columns = (tensor.shape()[1] as u128)
            .min(terms.frozen.values)
            .min(terms.frozen.cells);
        assert!(columns > 1);
        dst.axes[1].hi = u32::try_from(columns).unwrap();
        values.resize(columns as usize, 1.0_f32.to_bits());
        let larger = larger.encode(&terms.frozen).unwrap();
        let started = Instant::now();
        let (large_result, large_peak) = measured_workspace((measured / 8) as usize, |_| {
            assess(
                &version,
                &terms,
                &larger,
                None,
                Application::Preview { minimum: min },
                &mut Allowance {
                    workspace: measured / 8,
                    ..budget()
                },
                no_input,
            )
        });
        let large_elapsed = started.elapsed();
        let large_result = large_result.unwrap();
        assert!(large_result.workspace_floor > report.workspace_floor);
        assert!(large_peak as u64 <= measured / 8);
        assert!(large_peak > peak);
        for cap in [large_peak - 1, large_peak, large_peak + 1] {
            let (result, observed) = measured_workspace(cap, |_| {
                assess(
                    &version,
                    &terms,
                    &larger,
                    None,
                    Application::Preview { minimum: min },
                    &mut Allowance {
                        workspace: cap as u64,
                        ..budget()
                    },
                    no_input,
                )
            });
            assert_eq!(observed, large_peak);
            assert_eq!(
                result,
                if cap < large_peak {
                    Err(Code::LimitExceeded.into())
                } else {
                    Ok(large_result)
                }
            );
        }
        println!(
            "row fixture payload {} bytes, {} edited cells, {} usable heap peak bytes, {} logical workspace bytes, {} elapsed ns",
            larger.len(),
            columns,
            large_peak,
            large_result.workspace_floor,
            large_elapsed.as_nanos(),
        );

        let access = Access {
            principal: PRINCIPAL,
            operation: WORK_CHECK_LOCAL,
            job: Some([28; 32]),
            net,
        };
        let pool = pool(2, measured / 8);
        let source = pool
            .hold(&pin, access, None, &mut allowance(), |_| {
                Ok(Some(Arc::clone(&version)))
            })
            .unwrap();
        let opening = jobs
            .with_build_receipt(PRINCIPAL, &node, &pin, reference, |scope, objects| {
                let check = Check::from_receipt(
                    &node,
                    &source,
                    access,
                    (scope, reference),
                    (&rules, &formats),
                )?;
                check.run_live(
                    &node,
                    access,
                    objects,
                    (&mut budget(), 0, None),
                    |_| panic!("unexpected live parent lookup"),
                    no_input,
                )
            })
            .unwrap();
        assert!(matches!(opening.verdict, Verdict::Valid(_)));
        drop(source);

        stage_trace(&mut node, &traces, improved);
        node.follow([]).unwrap();
        assert_eq!(
            opening.terms.live_head(&node).unwrap().at().height,
            improved
        );
        refusal(
            opening.encode(&node, access, &budget()),
            Code::StaleReference,
        );
        drop(opening);
        let head = node.read(Select::Head).unwrap();
        let landing = head.training_landing(terms.context.start).unwrap();
        assert_eq!(landing.parent.block_id, row.id);
        assert_eq!(landing.parent, head.release());
        assert_ne!(landing.parent.point.model, release.point.model);
        assert!(head.ledger().improvements() > 0);
        assert!(!landing.writes.is_empty());
        assert_eq!(landing.writes[0].0, improved);
        assert!(landing.last_structure_or_transition < terms.context.start);
        for touched in trace_uses
            .iter()
            .filter(|usage| usage.mode == nacre_edit::Mode::Write)
        {
            let binding = touched.region.resolve(version.manifest()).unwrap();
            assert!(
                landing
                    .writes
                    .iter()
                    .any(|(_, entries)| entries.contains(&binding))
            );
        }
        refusal(
            jobs.with_build_receipt(PRINCIPAL, &node, &head, reference, |_, _| Ok(())),
            Code::NotFound,
        );
        let owner = operation::Owner::new(
            node,
            operation::Inputs {
                pool,
                jobs,
                rules,
                formats,
                approvals: Arc::default(),
                review_grant: Box::new(move |invoking, selected| {
                    if invoking.principal != ACTOR.principal
                        || invoking.client != ACTOR.client
                        || selected != at
                    {
                        return Err(Code::PermissionDenied);
                    }
                    Ok((
                        [24; 32],
                        GrantLimits {
                            grant: GRANT,
                            caps: RequestBudget {
                                requests: 4,
                                amounts: Debit::default(),
                            },
                            expiry: None,
                        },
                    ))
                }),
            },
            move |wanted| Ok(Some(pinned(&store, *wanted))),
            |_| Ok((allowance(), budget())),
        );
        let mut journal = Journal::open(&root).unwrap();
        journal.register_grant(GRANT).unwrap();
        let admission = Admission::new(auth, journal, owner, Hosting::Standalone);
        let codec = OperationCodec::new(WORK_CHECK_LOCAL).unwrap();
        let request = |payload: Reference| {
            codec
                .encode_request(&Value::Object(
                    [
                        (
                            "source".into(),
                            Value::Object(
                                [("height".into(), Value::String(height.to_string()))].into(),
                            ),
                        ),
                        ("payload".into(), payload.into_value()),
                    ]
                    .into(),
                ))
                .unwrap()
        };
        let dispatch = |payload, attempt: u8| {
            admission.dispatch(
                Caller::Bearer {
                    invoking: ACTOR,
                    secret: &bearer,
                },
                WORK_CHECK_LOCAL,
                &request(payload),
                Attempt::Work {
                    id: AttemptId([attempt; 32]),
                    effect: EffectId([25; 32]),
                    kind: Effect::Work,
                },
            )
        };
        refusal(dispatch(changed_length, 26), Code::NotFound);
        let reply = dispatch(reference, 27).unwrap();
        codec.encode_result(&reply).unwrap();
        let job = reply.get("job_id").unwrap().as_str().unwrap();
        let id = *blake3::Hash::from_hex(job).unwrap().as_bytes();
        let handle = admission
            .update(|auth, _| auth.resolve_handle(&bearer))
            .unwrap()
            .unwrap();
        assert_eq!(
            operation::resume(
                &admission,
                ACTOR,
                &handle,
                id,
                Attempt::Work {
                    id: AttemptId([28; 32]),
                    effect: EffectId([25; 32]),
                    kind: Effect::Work,
                },
            )
            .unwrap(),
            reply,
        );
        admission
            .update(|auth, owner| {
                let (node, jobs) = owner.stores_mut::<Catalog, nacre_exam::Public>();
                let status = jobs.status(auth, ACTOR, &bearer, node, id).unwrap();
                assert_eq!(
                    status.get("state").and_then(Value::as_str),
                    Some("complete")
                );
                let artifact =
                    Reference::from_value(status.get("result").unwrap(), "Artifact").unwrap();
                let raw = jobs
                    .read(auth, ACTOR, &bearer, node, artifact.id(), (0, 4096))
                    .unwrap();
                assert_eq!(
                    decode_document(&raw, "Artifact")
                        .unwrap()
                        .get("kind")
                        .and_then(Value::as_str),
                    Some(VERDICT)
                );
            })
            .unwrap();
        std::fs::write(scratch.0.join("job"), job).unwrap();
        drop(admission);

        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                LOCAL_CHECK_CASE,
                "--exact",
                "--test-threads=1",
                "--format=pretty",
                "--color=never",
            ])
            .env(LOCAL_CHECK_RESTART, &scratch.0)
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}",
            String::from_utf8_lossy(&child.stdout)
        );
        assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed; 0 failed; 0 ignored"));
    }

    #[test]
    fn pilot_local_edit_verdict() {
        let scratch = Scratch::new();
        let path = scratch.0.join("node");
        let mut node = node(&path, Catalog(Arc::default()));
        let store = Store::open(path.join("model")).unwrap();
        let pin = node.read(Select::Head).unwrap();
        let release = pin.release();
        let version = pinned(&store, release);
        let net = Net::new(pin.at().network, pin.at().fork).unwrap();
        let access = Access {
            principal: PRINCIPAL,
            operation: WORK_CHECK_LOCAL,
            job: Some([2; 32]),
            net,
        };
        let pool = pool(3, 64 << 20);
        let source = pool
            .resolve(
                &node,
                Select::At(pin.at()),
                access,
                None,
                &mut allowance(),
                |_| Ok(Some(Arc::clone(&version))),
            )
            .unwrap();
        let build_scope = build::Scope::new(
            JobBinding {
                id: [1; 32],
                net,
                grant: Some(GrantId([3; 32])),
                hosting: Hosting::Standalone,
            },
            blake3::derive_key("nacre/local/job-principal/v1", PRINCIPAL.as_bytes()),
            &pin,
        )
        .unwrap();

        let (rules, formats) = rule_preimages(&pin);
        let terms = Terms::from_pin(&pin, &rules, &formats).unwrap();
        let limits = terms.frozen;
        let payload = payload();
        let raw = payload.encode(&limits).unwrap();
        let declaration = payload.declaration(pin.at().height, &limits).unwrap();
        let receipt = import_payload(&pin, build_scope, &version, &payload, &raw, (&[], &[]));
        let reference = receipt.edit_payload().unwrap();
        let check = Check::prepare(
            &node,
            &source,
            access,
            (&receipt, reference),
            (&rules, &formats),
        )
        .unwrap();

        let approved = scratch.0.join("objects");
        rustix::fs::mkdir(&approved, rustix::fs::Mode::RWXU).unwrap();
        let root = Root::approve_data(approved.to_str().unwrap()).unwrap();
        let mut objects = ObjectStore::open(&root).unwrap();
        refusal(
            check.run(&node, access, &mut objects, None, &mut budget(), no_input),
            Code::MissingData,
        );
        assert_eq!(
            objects.scoped_job(build_scope.principal, &pin).publish(
                "EditPayload",
                raw.len() as u64,
                &mut raw.as_slice()
            ),
            Ok(reference)
        );

        let mut changed_recipe = payload.clone();
        changed_recipe.recipe.settings.push(1);
        let changed_raw = changed_recipe.encode(&limits).unwrap();
        let changed_reference = Reference::declared(
            "EditPayload",
            changed_raw.len() as u64,
            h(HashContext::EditPayload, &changed_raw),
        )
        .unwrap();
        refusal(
            Check::prepare(
                &node,
                &source,
                access,
                (&receipt, changed_reference),
                (&rules, &formats),
            ),
            Code::Unverified,
        );
        refusal(
            Check::prepare(
                &node,
                &source,
                Access {
                    principal: "bob",
                    ..access
                },
                (&receipt, reference),
                (&rules, &formats),
            ),
            Code::PermissionDenied,
        );
        let mut bad_rules = rules.clone();
        bad_rules.guards = [4; 32];
        refusal(
            Check::prepare(
                &node,
                &source,
                access,
                (&receipt, reference),
                (&bad_rules, &formats),
            ),
            Code::Unavailable,
        );

        let checked = declaration.check(&version, terms.context, &limits).unwrap();
        let admitted = AdmissionLocks::select(terms.context, limits, [checked]).unwrap();
        let prefix = Prefix::new(
            &version,
            terms.context,
            terms.context.first_inclusion,
            limits,
            check.minimum,
        )
        .unwrap();
        let direct = prefix
            .apply_revealed(&admitted[0], &payload, reference.id(), reference.bytes())
            .unwrap();
        let report = assess(
            &version,
            &terms,
            &raw,
            Some(&declaration),
            Application::Preview {
                minimum: check.minimum,
            },
            &mut budget(),
            no_input,
        )
        .unwrap();
        assert_eq!(
            report.resource.positions,
            direct.charge().positions().unwrap()
        );
        assert_eq!(report.resource.chunk_bytes, direct.charge().bytes);
        assert_eq!(report.resource.payload_bytes, direct.usage().bytes);
        assert_eq!(report.model, direct.manifest().model_hash());
        assert_eq!(report.overlay_bytes, direct.retained_overlay_bytes());
        assert_ne!(direct.manifest().model_hash(), release.point.model);
        assert!(store.read_manifest(direct.manifest().model_hash()).is_err());
        assert_eq!(node.read(Select::Head).unwrap().release(), release);

        let mut bad_declaration = declaration.clone();
        bad_declaration.uses[0].expected += 1;
        let invalid = check
            .run(
                &node,
                access,
                &mut objects,
                Some(&bad_declaration),
                &mut budget(),
                no_input,
            )
            .unwrap();
        assert!(matches!(
            invalid.verdict,
            Verdict::Invalid("payload declaration mismatch")
        ));

        let demand = 6 * u128::from(reference.bytes());
        for cap in [demand - 1, demand, demand + 1] {
            let result = check.run(
                &node,
                access,
                &mut objects,
                None,
                &mut Allowance {
                    read_bytes: cap,
                    ..budget()
                },
                no_input,
            );
            if cap < demand {
                refusal(result, Code::LimitExceeded);
            } else {
                assert!(
                    matches!(result.unwrap().verdict, Verdict::Valid(value) if *value == report)
                );
            }
        }

        let pending = check
            .run(&node, access, &mut objects, None, &mut budget(), no_input)
            .unwrap();
        let result_bytes = pending
            .verdict
            .encode(branch::at_value(pin.at()), u64::MAX, None)
            .unwrap()
            .bytes;
        refusal(
            pending.publish(
                &node,
                access,
                &mut objects,
                &Allowance {
                    verdict_bytes: result_bytes - 1,
                    ..budget()
                },
            ),
            Code::LimitExceeded,
        );
        let pending = check
            .run(&node, access, &mut objects, None, &mut budget(), no_input)
            .unwrap();
        let verdict = pending
            .publish(
                &node,
                access,
                &mut objects,
                &Allowance {
                    verdict_bytes: result_bytes,
                    ..budget()
                },
            )
            .unwrap();
        refusal(
            verdict.reopen(&node, access, reference, &mut objects, result_bytes - 1),
            Code::LimitExceeded,
        );
        for bytes in [result_bytes, result_bytes + 1] {
            let result = verdict
                .reopen(&node, access, reference, &mut objects, bytes)
                .unwrap();
            assert_eq!(result.get("at"), Some(&branch::at_value(pin.at())));
            assert_eq!(result.get("valid"), Some(&Value::Bool(true)));
        }
        refusal(
            verdict.reopen(&node, access, changed_reference, &mut objects, result_bytes),
            Code::StaleReference,
        );
        refusal(
            verdict.reopen(
                &node,
                Access {
                    job: Some([8; 32]),
                    ..access
                },
                reference,
                &mut objects,
                result_bytes,
            ),
            Code::PermissionDenied,
        );

        rule_and_resource_bounds(
            &version,
            &terms,
            &payload,
            &raw,
            &declaration,
            check.minimum,
            report,
        );
        recipe_bounds(&limits);
        aggregate_bounds(&version, &terms, check.minimum);
        growth_bounds(&version, &terms, &payload, check.minimum);
        landing_bounds(
            &version,
            &terms,
            &payload,
            &raw,
            &declaration,
            check.minimum,
        );
        assert!(registry::has_owner(WORK_CHECK_LOCAL));

        let first = node
            .stage_fixture_payment(release.block_id, [1; 32])
            .unwrap();
        node.follow([]).unwrap();
        let pending = check
            .run(&node, access, &mut objects, None, &mut budget(), no_input)
            .unwrap();
        let offer = node.read(Select::Head).unwrap().at();
        assert_eq!(offer.block_id, first);
        let different_source = pool
            .resolve(
                &node,
                Select::At(offer),
                access,
                None,
                &mut allowance(),
                |release| Ok(Some(pinned(&store, *release))),
            )
            .unwrap();
        refusal(
            Check::prepare(
                &node,
                &different_source,
                access,
                (&receipt, reference),
                (&rules, &formats),
            ),
            Code::StaleReference,
        );
        node.stage_fixture_payment(first, [1; 32]).unwrap();
        node.follow([]).unwrap();
        refusal(
            pending.publish(&node, access, &mut objects, &budget()),
            Code::StaleReference,
        );
        assert_eq!(
            verdict
                .reopen(&node, access, reference, &mut objects, result_bytes)
                .unwrap()
                .get("valid"),
            Some(&Value::Bool(true))
        );

        let mut alternate = release.block_id;
        for _ in 0..3 {
            alternate = node.stage_fixture_payment(alternate, [2; 32]).unwrap();
        }
        node.follow([]).unwrap();
        assert_eq!(node.read(Select::Head).unwrap().at().block_id, alternate);
        refusal(
            verdict.reopen(&node, access, reference, &mut objects, result_bytes),
            Code::StaleReference,
        );
    }

    fn rule_and_resource_bounds(
        version: &PinnedVersion,
        terms: &Terms,
        payload: &EditPayload,
        raw: &[u8],
        declaration: &Declaration,
        minimum: u128,
        report: Charge,
    ) {
        let run = |terms: &Terms, raw: &[u8], allowance: &mut Allowance| {
            assess(
                version,
                terms,
                raw,
                Some(declaration),
                Application::Preview { minimum },
                allowance,
                no_input,
            )
        };
        let scratch = raw.len() as u128
            + report.resource.chunk_bytes
            + 2 * version.manifest().stats().encoded_bytes;
        assert_eq!(report.workspace_floor, scratch);
        for cap in [scratch - 1, scratch, scratch + 1] {
            let result = run(
                terms,
                raw,
                &mut Allowance {
                    workspace: cap as u64,
                    ..budget()
                },
            );
            assert_eq!(
                result,
                if cap < scratch {
                    Err(Refusal::Local(Code::LimitExceeded))
                } else {
                    Ok(report)
                }
            );
        }

        type SetLimit = fn(&mut Limits, u128);
        let boundaries: [(u128, SetLimit); 3] = [
            (report.resource.payload_bytes, |l, n| l.payload_bytes = n),
            (report.resource.declaration_bytes, |l, n| {
                l.declaration_bytes = n
            }),
            (report.resource.chunk_bytes, |l, n| l.chunks.bytes = n),
        ];
        for (demand, limit) in boundaries {
            for cap in [demand - 1, demand, demand + 1] {
                let mut frozen = terms.frozen;
                limit(&mut frozen, cap);
                let result = run(&Terms { frozen, ..*terms }, raw, &mut budget());
                assert_eq!(result.is_ok(), cap >= demand, "{cap}: {result:?}");
            }
        }
        for height in [
            terms.last_registration - 1,
            terms.last_registration,
            terms.last_registration + 1,
        ] {
            assert_eq!(
                terms.registration_open(height).is_ok(),
                height < terms.last_registration
            );
        }
        for wire_version in [1u16, nacre_edit::VERSION, 3] {
            let mut raw = raw.to_vec();
            raw[..2].copy_from_slice(&wire_version.to_le_bytes());
            assert_eq!(
                run(terms, &raw, &mut budget()),
                if wire_version == nacre_edit::VERSION {
                    Ok(report)
                } else {
                    Err(Refusal::Invalid("payload encoding"))
                }
            );
        }
        let tick = terms.frozen.cells_per_tick;
        for saved in [tick - 1, tick, tick + 1] {
            let credit = nacre_edit::prune_credit(minimum + saved, minimum, tick).unwrap();
            assert_eq!(
                (credit.minimum, credit.credit),
                (minimum, u64::from(saved >= tick))
            );
        }

        let mut forbidden = payload.clone();
        forbidden.operations = vec![Op::Copy {
            src: declaration.uses[0].region.clone(),
            dst: Region {
                tensor_id: 1,
                ..declaration.uses[0].region.clone()
            },
        }];
        forbidden.rebase = true;
        assert!(matches!(
            forbidden.encode(&terms.frozen),
            Err(nacre_edit::Error::Invalid(
                "rebase requires neutral structure and Replace or LowRankAdd"
            ))
        ));

        let mut with_data = payload.clone();
        let digest = [7; 32];
        with_data.recipe.data.push(DataRef {
            content_hash: digest,
            license: "fixture".into(),
            locator: None,
        });
        let with_data = with_data.encode(&terms.frozen).unwrap();
        for (provenance, bytes, outcome) in [
            (
                Provenance::UnseenAudit,
                None,
                Err(Refusal::Local(Code::PermissionDenied)),
            ),
            (
                Provenance::Reviewed { available_at: 1 },
                Some(1),
                Err(Refusal::Local(Code::PermissionDenied)),
            ),
            (
                Provenance::Reviewed { available_at: 0 },
                None,
                Err(Refusal::Local(Code::MissingData)),
            ),
            (Provenance::Reviewed { available_at: 0 }, Some(1), Ok(())),
        ] {
            let result = assess(
                version,
                terms,
                &with_data,
                Some(declaration),
                Application::Preview { minimum },
                &mut budget(),
                |input| {
                    assert_eq!(input, Input::Data(digest));
                    Some(ReviewedInput { provenance, bytes })
                },
            );
            assert_eq!(result.map(|_| ()), outcome);
        }
    }

    type SetLimit = fn(&mut Limits, u128);

    fn recipe_bounds(limits: &Limits) {
        let recipe = Recipe {
            method: "fixture-v1".into(),
            optimizer: "none".into(),
            settings: vec![0; 1100],
            seed: [0; 32],
            contributor: Origin::Model {
                model_id: "fixture-model".into(),
                requests: vec!["first".into(), "second".into()],
            },
            probes: vec![
                Probe {
                    name: "fixture-probe".into(),
                    config: vec![0; 3],
                    result_hash: [1; 32]
                };
                2
            ],
            data: vec![
                DataRef {
                    content_hash: [2; 32],
                    license: "fixture".into(),
                    locator: Some("fixture-locator".into()),
                };
                2
            ],
        };
        let raw = recipe.encode(limits).unwrap();
        let boundaries: [(u128, SetLimit); 8] = [
            (raw.len() as u128, |l, n| l.recipe_bytes = n),
            (2, |l, n| l.probes = n),
            (2, |l, n| l.data = n),
            (2, |l, n| l.requests = n),
            ("fixture-model".len() as u128, |l, n| l.text_bytes = n),
            ("fixture-locator".len() as u128, |l, n| l.locator_bytes = n),
            (3, |l, n| l.config_bytes = n),
            (1100, |l, n| l.settings_bytes = n),
        ];
        for (demand, limit) in boundaries {
            for cap in [demand - 1, demand, demand + 1] {
                let mut limits = *limits;
                limit(&mut limits, cap);
                assert_eq!(
                    Recipe::decode(&raw, &limits).ok().as_ref(),
                    (cap >= demand).then_some(&recipe),
                    "recipe {demand} / {cap}",
                );
            }
        }
        let mut empty_origin = recipe;
        if let Origin::Model { requests, .. } = &mut empty_origin.contributor {
            requests.clear();
        }
        assert!(matches!(
            empty_origin.encode(limits),
            Err(nacre_edit::Error::Invalid("empty origin requests"))
        ));

        let mut extent = budget();
        let at = At {
            network: 0,
            fork: 0,
            height: 0,
            block_id: [0; 32],
        };
        let input = Input::Probe([1; 32]);
        for bytes in [limits.ref_bytes - 1, limits.ref_bytes, limits.ref_bytes + 1] {
            let result = extent.check_input(input, at, limits.ref_bytes, &mut |_| {
                Some(ReviewedInput {
                    provenance: Provenance::Reviewed { available_at: 0 },
                    bytes: Some(bytes as u64),
                })
            });
            assert_eq!(
                result,
                if bytes > limits.ref_bytes {
                    Err(Refusal::Invalid("recipe input bytes"))
                } else {
                    Ok(())
                }
            );
        }
        for cap in [0, 1, 2] {
            extent.lookups = cap;
            let result = extent.check_input(input, at, limits.ref_bytes, &mut |_| {
                assert_ne!(cap, 0);
                Some(ReviewedInput {
                    provenance: Provenance::Reviewed { available_at: 0 },
                    bytes: Some(1),
                })
            });
            assert_eq!(result.is_ok(), cap > 0);
            assert_eq!(extent.lookups, cap.saturating_sub(1));
        }
    }

    fn aggregate_bounds(version: &PinnedVersion, terms: &Terms, minimum: u128) {
        let mut edit = payload();
        let dst = edit.operations[0].destination().unwrap().clone();
        let embed = &version.manifest().tensors()[0];
        let row =
            u32::try_from(embed.geometry().chunk_elements(0).unwrap() / embed.shape()[1]).unwrap();
        edit.operations = vec![
            Op::LowRankAdd {
                dst: Region {
                    axes: vec![Span { lo: 0, hi: 2 }; 2],
                    ..dst.clone()
                },
                rank: 2,
                left: vec![0.5f32.to_bits(); 4],
                right: vec![0.5f32.to_bits(); 4],
                scale: 1.0f32.to_bits(),
            },
            Op::Replace {
                dst: Region {
                    axes: vec![
                        Span {
                            lo: row,
                            hi: row + 1,
                        },
                        dst.axes[1],
                    ],
                    ..dst
                },
                values: vec![1.0f32.to_bits()],
            },
        ];
        let raw = edit.encode(&terms.frozen).unwrap();
        let run = |terms: Terms| {
            assess(
                version,
                &terms,
                &raw,
                None,
                Application::Preview { minimum },
                &mut budget(),
                no_input,
            )
        };
        let report = run(*terms).unwrap();
        let charge = report.resource;
        assert_eq!(
            (
                charge.rank,
                charge.products,
                charge.values,
                charge.cells,
                charge.positions
            ),
            (2, 8, 10, 5, 2)
        );
        let boundaries: [(u128, SetLimit, &str); 7] = [
            (
                charge.operations,
                |l, n| l.operations = n,
                "list or byte count",
            ),
            (charge.uses, |l, n| l.uses = n, "uses"),
            (charge.cells, |l, n| l.cells = n, "destination cells"),
            (charge.rank, |l, n| l.rank = n, "LowRankAdd rank"),
            (
                charge.products,
                |l, n| l.products = n,
                "LowRankAdd products",
            ),
            (charge.values, |l, n| l.values = n, "aggregate F values"),
            (
                charge.positions,
                |l, n| l.chunks.positions = n,
                "changed chunk budget",
            ),
        ];
        for (demand, set, expected) in boundaries {
            for cap in [demand - 1, demand, demand + 1] {
                let mut terms = *terms;
                set(&mut terms.frozen, cap);
                let result = run(terms);
                if cap < demand {
                    assert_eq!(result, Err(Refusal::Invalid(expected)), "demand {demand}");
                } else {
                    assert_eq!(result, Ok(report));
                }
            }
        }

        for axes in 0..=4 {
            let region = Region {
                tensor_id: 0,
                slot: None,
                axes: vec![Span { lo: 0, hi: 1 }; axes],
            };
            assert_eq!(region.encode().is_ok(), (1..=3).contains(&axes));
            assert_eq!(region.resolve(version.manifest()).is_ok(), axes == 2);
        }
        for axis in 0..2 {
            let extent = u32::try_from(embed.shape()[axis]).unwrap();
            for hi in [extent - 1, extent, extent + 1] {
                let mut axes = vec![Span { lo: 0, hi: 1 }; 2];
                axes[axis] = Span { lo: extent - 2, hi };
                let region = Region {
                    tensor_id: 0,
                    slot: None,
                    axes,
                };
                assert_eq!(region.resolve(version.manifest()).is_ok(), hi <= extent);
            }
            for lo in [0, 1, 2] {
                let mut axes = vec![Span { lo: 0, hi: 1 }; 2];
                axes[axis].lo = lo;
                let region = Region {
                    tensor_id: 0,
                    slot: None,
                    axes,
                };
                assert_eq!(region.resolve(version.manifest()).is_ok(), lo == 0);
            }
        }

        let src = edit.operations[0].destination().unwrap().clone();
        let dst = Region {
            axes: vec![
                Span {
                    lo: row,
                    hi: row + 2,
                },
                Span { lo: 0, hi: 2 },
            ],
            ..src.clone()
        };
        edit.operations[1] = Op::Copy { src, dst };
        let declared = edit
            .declaration(terms.context.anchor.point.height, &terms.frozen)
            .unwrap();
        let footprint = declared
            .check(version, terms.context, &terms.frozen)
            .unwrap();
        assert_eq!(
            footprint
                .accesses()
                .iter()
                .filter(|access| access.mode == nacre_edit::Mode::Read)
                .count(),
            1
        );
        let raw = edit.encode(&terms.frozen).unwrap();
        let copied = assess(
            version,
            terms,
            &raw,
            Some(&declared),
            Application::Preview { minimum },
            &mut budget(),
            no_input,
        )
        .unwrap();
        assert_eq!(copied.resource.source_cells, 4);
        assert_eq!(copied.resource.uses, 3);
        assert_eq!(copied.resource.positions, 3);
        let geometry = embed.geometry();
        let first = geometry.chunk_elements(0).unwrap() as u128;
        let second = geometry.chunk_elements(1).unwrap() as u128;
        assert_eq!(copied.resource.chunk_bytes, 4 * (3 * first + 2 * second));

        let mut charged = nacre_store::Charge {
            destinations: u128::MAX,
            ..Default::default()
        };
        let extra = nacre_store::Charge {
            destinations: 1,
            ..Default::default()
        };
        assert!(
            charged
                .accumulate(
                    extra,
                    nacre_store::BudgetLimits {
                        positions: u128::MAX,
                        bytes: u128::MAX
                    }
                )
                .is_err()
        );
        assert_eq!(charged.destinations, u128::MAX);

        let scaled = Limits::production().scale_delivery(nacre_edit::DeliveryExponents {
            data: 96,
            positions: 1,
            registration: 2,
        });
        assert_eq!(scaled.payload_bytes, u128::MAX);
        assert_eq!(scaled.values, 1u128 << 126);
        assert_eq!(scaled.rank, 64 << 96);
        assert_eq!(scaled.operations, 65_536 << 2);
        assert_eq!(scaled.uses, 131_072 << 2);
        assert_eq!(scaled.declaration_bytes, 8_388_608 << 2);
        assert_eq!(scaled.chunks.positions, 32_768 << 1);
    }

    fn growth_bounds(
        version: &PinnedVersion,
        terms: &Terms,
        ordinary: &EditPayload,
        minimum: u128,
    ) {
        let width = match version.manifest().config().layers[0].feed_forward {
            nacre_model::FeedForward::Dense { width } => width as u32,
            _ => panic!("fixture main layer is dense"),
        };
        let edit_for = |to| {
            let mut edit = ordinary.clone();
            edit.kind = Kind::Add;
            edit.operations.insert(
                0,
                Op::Widen {
                    layer: LayerRef::Main(0),
                    new_intermediate: to,
                },
            );
            edit.encode(&terms.frozen).unwrap()
        };
        let run = |terms: Terms, raw: &[u8]| {
            assess(
                version,
                &terms,
                raw,
                None,
                Application::Preview { minimum },
                &mut budget(),
                no_input,
            )
        };
        let raw = edit_for(width + 16);
        let output = run(*terms, &raw).unwrap();
        assert!(output.resource.structural_cells > 1);
        for next in [width + 15, width + 16, width + 17] {
            assert_eq!(run(*terms, &edit_for(next)).is_ok(), next == width + 16);
        }
        let demand = output.resource.structural_cells;
        for cap in [demand - 1, demand, demand + 1] {
            let mut terms = *terms;
            terms.frozen.structural_cells = cap;
            assert_eq!(
                run(terms, &raw),
                if cap < demand {
                    Err(Refusal::Invalid("structural cells"))
                } else {
                    Ok(output)
                }
            );
        }

        for bytes in [75, 76, 77] {
            let capacity = CapacityParameters {
                payload_unit: bytes,
                ..terms.capacity
            };
            assert_eq!(
                run(Terms { capacity, ..*terms }, &raw),
                if bytes < 76 {
                    Err(Refusal::Invalid("one-unit post-decay floor"))
                } else {
                    Ok(output)
                }
            );
        }
        for work in [output.forward - 1, output.forward, output.forward + 1] {
            let mut terms = *terms;
            terms.frozen.score_budget = work;
            let result = run(terms, &raw);
            assert_eq!(result.is_ok(), work >= output.forward, "{result:?}");
        }
    }

    fn landing_bounds(
        anchor: &PinnedVersion,
        terms: &Terms,
        payload: &EditPayload,
        raw: &[u8],
        declaration: &Declaration,
        minimum: u128,
    ) {
        // Isolated payment-parent fixtures for the edit owner. The scoped
        // Check entry above accepts only releases obtained from the coordinator.
        let mut release = *anchor.release();
        release.block_id = [8; 32];
        let landing = terms.context.first_inclusion;
        release.point.height = landing - 1;
        let parent = pinned(anchor.store(), release);
        let checked = declaration
            .check(anchor, terms.context, &terms.frozen)
            .unwrap();
        let write = checked.accesses()[0].binding.clone();
        let run = |parent: &PinnedVersion, frozen: &Terms, live: &Limits, writes, structure| {
            assess(
                anchor,
                frozen,
                raw,
                Some(declaration),
                Application::Landing {
                    parent,
                    limits: live,
                    forward: frozen.forward,
                    minimum,
                    intervening_structure: structure,
                    writes,
                    reads: vec![],
                },
                &mut budget(),
                no_input,
            )
        };
        let allowed = run(&parent, terms, &terms.frozen, vec![], false).unwrap();
        assert_eq!(
            run(&parent, terms, &terms.frozen, vec![write], false),
            Err(Refusal::Invalid("prior accepted write"))
        );
        assert_eq!(
            run(&parent, terms, &terms.frozen, vec![], true),
            Err(Refusal::Invalid("live parent layout or release"))
        );

        for height in [landing - 2, landing - 1, landing] {
            release.point.height = height;
            let parent = pinned(anchor.store(), release);
            assert_eq!(
                run(&parent, terms, &terms.frozen, vec![], false),
                if height + 1 == landing {
                    Ok(allowed)
                } else {
                    Err(Refusal::Invalid("outside trial inclusion window"))
                }
            );
        }
        let demand = allowed.resource.payload_bytes;
        for cap in [demand - 1, demand, demand + 1] {
            let mut limits = terms.frozen;
            limits.payload_bytes = cap;
            limits.block_payload_bytes = cap;
            let fixed = Terms {
                frozen: limits,
                ..*terms
            };
            assert_eq!(
                run(&parent, &fixed, &terms.frozen, vec![], false).is_ok(),
                cap >= demand
            );
            assert_eq!(
                run(&parent, terms, &limits, vec![], false).is_ok(),
                cap >= demand
            );
        }
        let wrong = TrialContext {
            anchor: *parent.release(),
            ..terms.context
        };
        assert!(matches!(
            declaration.check(anchor, wrong, &terms.frozen),
            Err(nacre_edit::Error::Stale("trial start"))
        ));
        let old_minimum =
            Prefix::new(anchor, terms.context, landing, terms.frozen, minimum - 1).unwrap();
        let admitted = AdmissionLocks::select(terms.context, terms.frozen, [checked]).unwrap();
        assert_eq!(
            old_minimum
                .apply(&admitted[0], payload)
                .unwrap()
                .credit()
                .minimum,
            minimum - 1
        );
    }
}
