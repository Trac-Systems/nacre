//! Strict execution of ordered closed-choice nodes against one snapshot.

use std::{num::NonZeroUsize, sync::Arc};

use nacre_exam::{Graded, Scenario};
use nacre_scorer::{
    ChoiceJob, Choices, Error, GroupProjector, MAX_JOBS, Projector, QuantizedWeights, Result,
    Scorer, V,
    allowance::{
        Amounts, Cause, DeviceCall, Hold, Meter, Outcome, Phase, Placement, Resource, ResourceKind,
        capacity_bytes, strict_attempt,
    },
    forward::prefill_memory,
    nonlinear::with_existing_activation_caches,
    weights::count_fallbacks,
};

use ResourceKind::{HostBytes, ScratchBytes, Work, Workers};

pub struct ChoiceInput {
    pub scenario: usize,
    pub node: usize,
    prefix: Vec<u32>,
    alternatives: Vec<u32>,
}

impl ChoiceInput {
    /// Heap capacity owned by this input, excluding its slot in the outer vector.
    pub fn token_storage_bytes(&self) -> u128 {
        capacity_bytes::<u32>(self.prefix.capacity())
            + capacity_bytes::<u32>(self.alternatives.capacity())
    }

    pub fn job(&self) -> ChoiceJob<'_> {
        ChoiceJob {
            prefix: &self.prefix,
            alternatives: &self.alternatives,
        }
    }
}

/// Prepare node jobs from one staged 05 body in scenario and option preorder.
/// The catalog owns kind and state validation. Check the traversal and complete
/// prefix allowance here before any prepared jobs can be submitted. Staging
/// precedes the attempt meter. Callers reporting memory can report the outer
/// vector capacity and each input's token storage separately.
pub fn graded_choice_inputs(graded: &Graded) -> Result<Vec<ChoiceInput>> {
    let scenarios = graded.scenarios.as_slice();
    if scenarios.is_empty() {
        return Err(Error::InvalidInput("graded scenario count"));
    }
    let mut inputs = Vec::new();
    let mut prefix_ids = 256;
    for (scenario, body) in scenarios.iter().enumerate() {
        let nodes = body.nodes.as_slice();
        if nodes.is_empty() {
            return Err(Error::InvalidInput("graded node count"));
        }
        let mut tree = Traversal {
            scenario,
            body,
            seen: 0,
            prefix_ids: &mut prefix_ids,
            inputs: &mut inputs,
        };
        tree.visit(0, body.prompt.as_slice(), 1)?;
        if tree.seen.count_ones() as usize != nodes.len() {
            return Err(Error::InvalidInput("unreachable graded node"));
        }
    }
    Ok(inputs)
}

struct Traversal<'a> {
    scenario: usize,
    body: &'a Scenario,
    seen: u32,
    prefix_ids: &'a mut usize,
    inputs: &'a mut Vec<ChoiceInput>,
}

impl Traversal<'_> {
    fn visit(&mut self, node: usize, prefix: &[u32], depth: usize) -> Result<()> {
        let options = self
            .body
            .nodes
            .as_slice()
            .get(node)
            .ok_or(Error::InvalidInput("graded child index"))?
            .options
            .as_slice();
        let bit = 1u32 << node;
        if depth > 4 || self.seen & bit != 0 {
            return Err(Error::InvalidInput("graded tree shape/depth"));
        }
        self.seen |= bit;
        *self.prefix_ids = self
            .prefix_ids
            .checked_sub(prefix.len())
            .ok_or(Error::InvalidInput("graded aggregate prefix IDs"))?;
        let mut alternatives = Vec::new();
        alternatives
            .try_reserve_exact(options.len())
            .map_err(|_| Error::Allocation("graded alternatives"))?;
        alternatives.extend(options.iter().map(|edge| edge.token));
        ChoiceJob {
            prefix,
            alternatives: &alternatives,
        }
        .validate()?;
        let mut retained_prefix = Vec::new();
        retained_prefix
            .try_reserve_exact(prefix.len())
            .map_err(|_| Error::Allocation("graded prefix"))?;
        retained_prefix.extend_from_slice(prefix);
        self.inputs
            .try_reserve(1)
            .map_err(|_| Error::Allocation("graded choice inputs"))?;
        self.inputs.push(ChoiceInput {
            scenario: self.scenario,
            node,
            prefix: retained_prefix,
            alternatives,
        });
        for option in options {
            let child = usize::from(option.next);
            if child == 255 {
                if !option.reply.as_slice().is_empty() {
                    return Err(Error::InvalidInput("terminal graded reply"));
                }
                continue;
            }
            if child <= node {
                return Err(Error::InvalidInput("graded child order"));
            }
            let reply = option.reply.as_slice();
            let length = prefix.len() + 1 + reply.len();
            if length > *self.prefix_ids {
                return Err(Error::InvalidInput("graded aggregate prefix IDs"));
            }
            let mut continuation = Vec::new();
            continuation
                .try_reserve_exact(length)
                .map_err(|_| Error::Allocation("graded continuation"))?;
            continuation.extend_from_slice(prefix);
            continuation.push(option.token);
            continuation.extend_from_slice(reply);
            self.visit(child, &continuation, depth + 1)?;
        }
        Ok(())
    }
}

pub struct ChoiceJobs<'a> {
    items: &'a [ChoiceJob<'a>],
    jobs_per_call: usize,
    longest: usize,
    work: u128,
    output_bytes: u128,
}

pub struct ChoiceColumn {
    rows: Vec<Choices>,
    cpu_retry: Option<Error>,
    _storage: Hold,
}

impl ChoiceColumn {
    pub fn rows(&self) -> &[Choices] {
        &self.rows
    }

    pub fn cpu_retry(&self) -> Option<&Error> {
        self.cpu_retry.as_ref()
    }
}

impl<'a> ChoiceJobs<'a> {
    /// Each entry is one node in the caller's traversal order. Validate even
    /// the last entry before setup, retaining every repeated prefix.
    pub fn new(items: &'a [ChoiceJob<'a>], jobs_per_call: NonZeroUsize) -> Result<Self> {
        if items.is_empty() {
            return Err(Error::InvalidInput("number of choice jobs"));
        }
        let mut longest = 0;
        let mut work = 0;
        let mut output_bytes = native_vector::<Choices>(items.len())?;
        if output_bytes > isize::MAX as u128 {
            return Err(Error::Overflow("choice column length"));
        }
        for item in items {
            item.validate()?;
            longest = longest.max(item.prefix.len());
            work += item.prefix.len() as u128;
            output_bytes += 2 * native_vector::<u32>(item.alternatives.len())?;
        }
        Ok(Self {
            items,
            jobs_per_call: jobs_per_call.get().min(MAX_JOBS),
            longest,
            work,
            output_bytes,
        })
    }

    pub fn slabs(&self) -> impl Iterator<Item = &'a [ChoiceJob<'a>]> {
        super::slabs(self.items, self.jobs_per_call, |item| item.prefix.len())
    }

    pub fn score_cpu(&self, weights: Arc<QuantizedWeights>, meter: &Meter) -> Result<ChoiceColumn> {
        self.attempt(&weights, Placement::Cpu, Phase::Forward, meter, || {
            Ok(GroupProjector)
        })
    }

    /// The factory must prepare a strict projector and bind it to the supplied
    /// snapshot and placement. Backends with private allocations and transfers
    /// account for them using the same meter. Replay starts a fresh CPU attempt.
    pub fn score_with_projector<P: Projector>(
        &self,
        weights: Arc<QuantizedWeights>,
        placement: Placement,
        meter: &Meter,
        prepare: impl FnOnce(&QuantizedWeights, &Meter) -> Result<P>,
        cpu_replay: bool,
    ) -> Result<ChoiceColumn> {
        if placement == Placement::Cpu {
            return Err(Error::InvalidInput("choice projector placement"));
        }
        let attempt = self.attempt(&weights, placement, Phase::Forward, meter, || {
            prepare(&weights, meter)
        });
        match attempt {
            Err(error) if cpu_replay && replayable(&error) => {
                let mut column =
                    self.attempt(&weights, Placement::Cpu, Phase::Replay, meter, || {
                        Ok(GroupProjector)
                    })?;
                column.cpu_retry = Some(error);
                Ok(column)
            }
            result => result,
        }
    }

    fn attempt<P: Projector>(
        &self,
        weights: &Arc<QuantizedWeights>,
        placement: Placement,
        phase: Phase,
        meter: &Meter,
        prepare: impl FnOnce() -> Result<P>,
    ) -> Result<ChoiceColumn> {
        let mut work = meter.reserve(
            Amounts::default().with(Work, self.work).with(Workers, 1),
            phase,
            placement,
        )?;
        let mut storage = meter.reserve(
            Amounts::default().with(HostBytes, self.output_bytes),
            phase,
            placement,
        )?;
        // The forward scorer owns its temporary allocation. Admit one
        // causal session and its logit working set using the scorer's
        // geometry, since there is only one live choice node at a time.
        let memory = prefill_memory(weights.config());
        let vocabulary = if placement == Placement::Cpu {
            // The serial CPU head returns one owned row directly. Native
            // projectors account for their private staging separately.
            native_vector::<i32>(V)?
        } else {
            2 * capacity_bytes::<i32>(V)
        };
        let scratch = memory.per_sequence
            + memory.per_forward_row
            + self.longest as u128 * memory.per_context_id
            + vocabulary;
        let _scratch = meter.reserve(
            Amounts::default()
                .with(HostBytes, scratch)
                .with(ScratchBytes, scratch),
            phase,
            placement,
        )?;
        let mut rows = Vec::new();
        rows.try_reserve_exact(self.items.len())
            .map_err(|_| Error::Allocation("choice column"))?;
        storage.record_allocation(
            Amounts::default().with(HostBytes, native_vector::<Choices>(rows.capacity())?),
        )?;
        let (result, fallbacks) = count_fallbacks(|| {
            strict_attempt(meter.cancellation(), phase, placement, || {
                meter.cancellation().check(phase, placement)?;
                let scorer = Scorer::with_shared_quantized(Arc::clone(weights), prepare()?);
                let projector = scorer.projector();
                let result = if placement != Placement::Cpu
                    && projector.scoring_binding() != Some((weights.binding(), placement))
                {
                    Err(Resource {
                        kind: Work,
                        phase: Phase::Bind,
                        placement,
                        cause: Cause::StaleBinding,
                        requested: 0,
                        available: 0,
                        used: 0,
                    }
                    .into())
                } else {
                    with_existing_activation_caches(|| {
                        self.collect(&scorer, &mut work, &mut storage, &mut rows)
                    })
                };
                let completion = projector.complete_attempt();
                result?;
                completion?;
                meter.cancellation().check(Phase::Completion, placement)
            })
        });
        result?;
        if fallbacks != Default::default() {
            return Err(Error::Projection(
                "checked choice projection used CPU fallback",
            ));
        }
        Ok(ChoiceColumn {
            rows,
            cpu_retry: None,
            _storage: storage,
        })
    }

    fn collect<P: Projector>(
        &self,
        scorer: &Scorer<P>,
        work: &mut Hold,
        storage: &mut Hold,
        rows: &mut Vec<Choices>,
    ) -> Result<()> {
        for slab in self.slabs() {
            for item in slab {
                // Choice batches process independent nodes serially. Issue
                // work at each node so aborted batches release unissued work.
                let issued = work.issue(DeviceCall::Work(item.prefix.len() as u128))?;
                let result = scorer.choices(item.prefix, item.alternatives);
                issued.finish(if result.is_ok() {
                    Outcome::Completed
                } else {
                    Outcome::Failed
                });
                let answer = result?;
                storage.record_allocation(Amounts::default().with(
                    HostBytes,
                    native_vector::<u32>(answer.masses.capacity())?
                        + native_vector::<i32>(answer.logits.capacity())?,
                ))?;
                rows.push(answer);
            }
        }
        Ok(())
    }
}

fn native_vector<T>(capacity: usize) -> Result<u128> {
    nacre_host::alloc::collection_bytes::<T>(capacity)
        .ok_or(Error::Overflow("choice column backing size"))
}

fn replayable(error: &Error) -> bool {
    match error {
        Error::Resource(resource) => matches!(
            resource.cause,
            Cause::Limit | Cause::Device | Cause::Allocation | Cause::Measurement
        ),
        Error::Projection(_) | Error::Allocation(_) => true,
        _ => false,
    }
}
