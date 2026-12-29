//! A staged candidate's private check, scored with the caller's lock
//! released (03 Backends and node scoring, 12 §2).
//!
//! [`Coordinator::stage`] scores the sampled rows of a scored block in the
//! middle of staging. A host that serves requests from the same node
//! holds its lock for that whole time. [`Coordinator::stage_or_check`] stops
//! at that point instead and hands the check back. It takes exactly the
//! inputs the inline check reads: the replayed panel, the header, the
//! recorded sample plan, the rules, the auxiliary work and the memory
//! allowance of that staging attempt. The caller scores it with its lock
//! released and passes the rows to [`Coordinator::stage_checked`], which
//! stages the block again under the lock. The rows are used only if that
//! staging reaches the same check: same block, plan, panel, models, auxiliary
//! work and rules. Otherwise the new check is handed back.
//!
//! The first pass leaves what a staging attempt that waits leaves: the plan
//! and markers of the check it reached, and replay's content-addressed
//! writes. Nothing is retained, ranked or journaled until the second pass.

use super::*;
use items::CheckPlan;

/// The outcome of [`Coordinator::stage_or_check`] and
/// [`Coordinator::stage_checked`].
pub enum Staging {
    /// The block is staged under this ID, as [`Coordinator::stage`] returns.
    Staged(Hash),
    /// Its private check must score first. Nothing is retained yet.
    Check(Box<PrivateCheck>),
}

/// The inputs a staged block's private check reads, owned so that it can
/// score while the caller holds no lock on the node.
pub struct PrivateCheck {
    input: BlockInput,
    key: CheckKey,
    panel: Panel,
    header: BlockHeader,
    env: Environment,
    rules: Arc<Rules>,
    plan: CheckPlan,
    auxiliary: u128,
    memory: capacity::MemoryAllowance,
}

/// A scored private check and the block it belongs to.
pub struct CheckedRows {
    input: BlockInput,
    key: Box<CheckKey>,
    proof: Result<Option<Vec<u8>>>,
}

/// Everything the check's result depends on besides the node's own scoring
/// environment and the memory it was admitted with.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct CheckKey {
    id: Hash,
    plan: CheckPlan,
    root: Hash,
    models: Vec<Hash>,
    auxiliary: u128,
    rules: OrderParameters,
}

impl CheckKey {
    pub(super) fn new(
        id: Hash,
        plan: &CheckPlan,
        panel: &Panel,
        auxiliary: u128,
        rules: &OrderParameters,
    ) -> Self {
        Self {
            id,
            plan: plan.clone(),
            root: panel.root(),
            models: panel.models.iter().map(Manifest::model_hash).collect(),
            auxiliary,
            rules: rules.clone(),
        }
    }
}

/// How staging runs the private check it reaches.
pub(super) enum CheckStep {
    /// Score it in place, under whatever the caller holds.
    Inline,
    /// Hand it back unscored.
    Defer,
    /// Use these rows if they belong to the same check, else hand it back.
    Scored(Box<CheckKey>, Result<Option<Vec<u8>>>),
}

impl Staging {
    /// The ID of a block staged with its check scored in place.
    pub(super) fn inline(self) -> Hash {
        match self {
            Self::Staged(id) => id,
            Self::Check(_) => unreachable!("an inline check is scored in place"),
        }
    }
}

impl PrivateCheck {
    #[allow(clippy::too_many_arguments, reason = "the inline check's own inputs")]
    pub(super) fn new(
        input: BlockInput,
        key: CheckKey,
        panel: Panel,
        header: BlockHeader,
        env: Environment,
        rules: Arc<Rules>,
        plan: CheckPlan,
        auxiliary: u128,
        memory: capacity::MemoryAllowance,
    ) -> Self {
        Self {
            input,
            key,
            panel,
            header,
            env,
            rules,
            plan,
            auxiliary,
            memory,
        }
    }

    /// The checked block's ID.
    pub fn id(&self) -> Hash {
        self.key.id
    }

    /// Score the check as staging would. The caller holds no lock on the
    /// node. A scoring failure is kept as the check's result, so the
    /// second staging pass reports it as the inline check would.
    pub fn run(self) -> CheckedRows {
        let Self {
            input,
            key,
            panel,
            header,
            env,
            rules,
            plan,
            auxiliary,
            memory,
        } = self;
        let proof = panel.private_check(&header, &env, &rules.order, &plan, auxiliary, memory);
        CheckedRows {
            input,
            key: Box::new(key),
            proof,
        }
    }

    /// The rows of a sample that missed every faulty row, without scoring.
    /// Under `Check::Sample` a block with an unsampled row fault stages and
    /// can be selected (06 Finality and recovery). Daemon fixtures use this
    /// to select a block whose fault a dispute then proves.
    #[cfg(feature = "fixture-replay")]
    pub fn fixture_unsampled(self) -> CheckedRows {
        CheckedRows {
            input: self.input,
            key: Box::new(self.key),
            proof: Ok(None),
        }
    }
}

impl CheckedRows {
    /// The checked block's ID.
    pub fn id(&self) -> Hash {
        self.key.id
    }

    fn into_parts(self) -> (BlockInput, CheckStep) {
        (self.input, CheckStep::Scored(self.key, self.proof))
    }
}

impl<S: CatalogSource, D: Clone> Coordinator<S, D> {
    /// [`Self::stage`] for a caller that releases its lock while the private
    /// check scores. A block whose check must score returns
    /// [`Staging::Check`] before anything is retained. Score it with
    /// [`PrivateCheck::run`] and finish with [`Self::stage_checked`].
    pub fn stage_or_check(&mut self, input: BlockInput) -> Result<Staging> {
        self.stage_with(input, CheckStep::Defer)
    }

    /// Stage the checked block again with its scored rows. Staging repeats
    /// every check under the caller's lock. The rows replace the scoring
    /// only if it reaches the same check, else the new check is returned.
    pub fn stage_checked(&mut self, checked: CheckedRows) -> Result<Staging> {
        let (input, step) = checked.into_parts();
        self.stage_with(input, step)
    }

    /// Hold this node's next scoring call, as a slow scorer: `started`
    /// receives once it begins, and it goes on once `resume` sends or is
    /// dropped. Tests use it to show what the node serves meanwhile.
    #[cfg(any(test, feature = "fixture-replay"))]
    pub fn hold_next_score(&self) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        self.env.scoring.hold_next()
    }
}
