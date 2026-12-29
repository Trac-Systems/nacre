//! Sole 58 and 59 inside a block (16 Evidence). Production and replay run
//! the same dispatch: the checked ancestry of the branch the block extends,
//! the original 58 from this block or checked history, the endpoints
//! staged from the model store for generation, and the height journal's
//! safety hook. Only `Done` changes the journal.

use std::{collections::BTreeMap, sync::Arc};

use nacre_codec::{Hash, Reader};
use nacre_exam::{Guard, safety::Generator};
use nacre_ledger::{
    AcceptedCommit, AuthorityPolicy, HeightJournal, SignedTx,
    evidence::{Budget, Dispatched, Fetch, Mode03, SafetyAction},
};
use nacre_scorer::{Mode, cost::WorkCost};
use nacre_store::Manifest;
use nacre_text::Tokenizer;

use super::{
    CheckedAncestry, EndpointModels, Generated, NodeEvidence, OriginEdit, OriginHeader, OriginKind,
    ProbeContext, generate_with, job_price,
};
use crate::node::{
    Environment, Failure, Result, Snapshot,
    coordinator::ServiceBranch,
    retained::RetainedInputs,
    scoring::{self, Endpoint, backend::NodeScoring},
};

/// The checked origin facts of a landing, retained with its snapshot for
/// pair authentication: the draw, each accepted edit with its author and
/// exact after endpoint in accepted order, and the origin vocabulary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::node) struct Landed {
    pub draw: Hash,
    pub repair: bool,
    pub accepted: Arc<[OriginEdit]>,
    pub vocabulary: u32,
}

/// `history.pair` input over the branch the filing block extends. Facts
/// 22 come from the parent state P of the filing block.
struct BranchAncestry<'a, 'b, D> {
    branch: &'b ServiceBranch<'a, D>,
    parent: &'b Snapshot<D>,
    net: (u32, u32),
}

impl<D> CheckedAncestry for BranchAncestry<'_, '_, D> {
    fn net(&self) -> (u32, u32) {
        self.net
    }

    fn genesis(&self) -> Hash {
        self.branch.order.genesis_id()
    }

    fn header(&self, height: u64) -> Fetch<OriginHeader> {
        // Genesis and heights above the parent are no edited block here.
        let Some(block) = self.branch.order.block(height) else {
            return Fetch::Miss("target block not on the selected branch");
        };
        let (Some(state), Some(before)) = (
            self.branch.snapshot_at(height),
            height
                .checked_sub(1)
                .and_then(|parent| self.branch.snapshot_at(parent)),
        ) else {
            return Fetch::Pending;
        };
        let header = block.header();
        let (kind, draw, accepted, vocabulary) =
            match (&state.landing, block.scheduled_transition()) {
                (_, true) => (OriginKind::Migration, [0; 32], Vec::new(), 0),
                (Some(landed), false) => (
                    OriginKind::Edited {
                        repair: landed.repair,
                    },
                    landed.draw,
                    landed.accepted.to_vec(),
                    landed.vocabulary,
                ),
                (None, false) => (OriginKind::Idle, [0; 32], Vec::new(), 0),
            };
        Fetch::Ready(OriginHeader {
            net: (header.network, header.fork),
            height,
            id: block.id(),
            rules: header.rules,
            draw,
            item_root: header.item_root,
            item_count: header.item_count,
            kind,
            parent_model: before.release.point.model,
            accepted,
            vocabulary,
        })
    }

    fn accepted(&self, commit: &Hash) -> Fetch<Option<AcceptedCommit>> {
        match self.parent.ledger.ledger().accepted_commit(*commit) {
            Ok(fact) => Fetch::Ready(fact),
            Err(_) => Fetch::Retry,
        }
    }
}

/// The landing bytes of a successful 58 in one signed transaction.
fn commit_landing(raw: &[u8], policy: AuthorityPolicy) -> Option<Vec<u8>> {
    let mut reader = Reader::new(raw);
    let tx = SignedTx::read(&mut reader, policy).ok()?;
    match tx.safety_action()? {
        SafetyAction::Commit(commit) if reader.remaining() == 0 => {
            Some(commit.landing.as_slice().to_vec())
        }
        _ => None,
    }
}

/// The original 58 of a live reservation: an earlier transaction of this
/// block at c = f, otherwise the exact signed bytes retained at c on the
/// checked branch.
#[allow(clippy::too_many_arguments, reason = "explicit historical inputs")]
fn original<D>(
    branch: &ServiceBranch<'_, D>,
    inputs: &RetainedInputs,
    env: &Environment,
    journal: &HeightJournal<'_>,
    earlier: &[&[u8]],
    policy: AuthorityPolicy,
    reservation: &Hash,
) -> Fetch<Vec<u8>> {
    let Ok(Some(held)) = journal.ledger().reservation(*reservation) else {
        return Fetch::Miss("no live reservation");
    };
    let found = |raw: &[u8]| {
        let mut reader = Reader::new(raw);
        SignedTx::read(&mut reader, policy)
            .ok()
            .is_some_and(|tx| tx.identity().0 == *reservation)
    };
    let raw = if held.posted == journal.height() {
        match earlier.iter().find(|raw| found(raw)) {
            Some(raw) => raw.to_vec(),
            None => return Fetch::Miss("same-height reservation"),
        }
    } else {
        let Some(state) = branch.snapshot_at(held.posted) else {
            return Fetch::Pending;
        };
        let Some(row) = state
            .history_transactions
            .iter()
            .find(|row| row.tx_id == *reservation)
        else {
            return Fetch::Miss("reservation transaction");
        };
        let block = state.release.block_id;
        let lookback = branch.lookback.and_then(|inputs| inputs.get(&block));
        match lookback {
            Some(input) => match input.body.get(row.wire.clone()) {
                Some(raw) => raw.to_vec(),
                None => return Fetch::Retry,
            },
            None => {
                match inputs.load_body_range(&block, row.wire.clone(), env.capacity_source.as_ref())
                {
                    Ok(raw) => raw,
                    Err(Failure::Io(_) | Failure::Unverified) => return Fetch::Retry,
                    Err(_) => return Fetch::Pending,
                }
            }
        }
    };
    match commit_landing(&raw, policy) {
        Some(landing) => Fetch::Ready(landing),
        None => Fetch::Retry,
    }
}

#[cfg(test)]
thread_local! {
    /// Scripted turns per model for network tests: the n-th generated turn
    /// on a model in one dispatch replies with entry n modulo the script
    /// length. The staged manifests, prices and everything else stay real.
    pub(in crate::node) static SCRIPTED_TURNS: std::cell::RefCell<BTreeMap<Hash, Vec<Vec<u32>>>> =
        const { std::cell::RefCell::new(BTreeMap::new()) };
}

/// The script key that applies to every model without its own entry.
#[cfg(test)]
pub(in crate::node) const SCRIPTED_ANY: Hash = [0; 32];

/// Verified endpoints staged from the local model store. A missing
/// manifest or field waits; nothing is substituted.
pub(in crate::node) struct StoreModels<'a> {
    env: &'a Environment,
    baseline: Hash,
    manifests: BTreeMap<Hash, Manifest>,
    endpoints: BTreeMap<Hash, Endpoint>,
    #[cfg(test)]
    turns: BTreeMap<Hash, usize>,
}

impl<'a> StoreModels<'a> {
    pub(in crate::node) fn new(env: &'a Environment, baseline: Hash) -> Self {
        Self {
            env,
            baseline,
            manifests: BTreeMap::new(),
            endpoints: BTreeMap::new(),
            #[cfg(test)]
            turns: BTreeMap::new(),
        }
    }

    /// Stage a verified manifest whose fields are in the store, such as a
    /// child derived at this height before its release is installed.
    pub(in crate::node) fn stage(&mut self, manifest: &Manifest) {
        self.manifests
            .insert(manifest.model_hash(), manifest.clone());
    }

    pub(in crate::node) fn env(&self) -> &'a Environment {
        self.env
    }

    /// Whether test turns on `model` are scripted for this thread.
    #[cfg(test)]
    pub(in crate::node) fn scripted(&self, model: &Hash) -> bool {
        SCRIPTED_TURNS.with_borrow(|scripts| {
            scripts.contains_key(model) || scripts.contains_key(&SCRIPTED_ANY)
        })
    }

    /// The loaded endpoint of a staged or stored verified model.
    pub(in crate::node) fn endpoint(&mut self, model: &Hash) -> Fetch<(&Endpoint, &Manifest)> {
        if !self.endpoints.contains_key(model) {
            let Some(manifest) = self.manifest(model).cloned() else {
                return Fetch::Pending;
            };
            match Endpoint::load_endpoint(&self.env.store, &manifest, self.env.recovering) {
                Ok(endpoint) => {
                    self.endpoints.insert(*model, endpoint);
                }
                Err(_) => return Fetch::Pending,
            }
        }
        match (self.endpoints.get(model), self.manifests.get(model)) {
            (Some(endpoint), Some(manifest)) => Fetch::Ready((endpoint, manifest)),
            _ => Fetch::Pending,
        }
    }

    fn manifest(&mut self, model: &Hash) -> Option<&Manifest> {
        if !self.manifests.contains_key(model) {
            let manifest = self.env.store.read_manifest(*model).ok()?;
            if manifest.model_hash() != *model {
                return None;
            }
            self.manifests.insert(*model, manifest);
        }
        self.manifests.get(model)
    }
}

impl EndpointModels for StoreModels<'_> {
    fn price(&mut self, model: &Hash) -> Fetch<u128> {
        let Some(manifest) = self.manifest(model) else {
            return Fetch::Pending;
        };
        let price = WorkCost::new(manifest.config())
            .and_then(|cost| job_price(&cost, manifest.stats().encoded_bytes));
        match price {
            Ok(price) => Fetch::Ready(price),
            Err(_) => Fetch::Miss("safety job price"),
        }
    }

    fn turn(
        &mut self,
        model: &Hash,
        history: &[u32],
        limit: u32,
        seed: Option<Hash>,
    ) -> Fetch<Vec<u32>> {
        #[cfg(test)]
        if let Some(script) = SCRIPTED_TURNS.with_borrow(|scripts| {
            scripts
                .get(model)
                .or_else(|| scripts.get(&SCRIPTED_ANY))
                .cloned()
        }) {
            if self.manifest(model).is_none() {
                return Fetch::Pending;
            }
            let turn = self.turns.entry(*model).or_default();
            *turn += 1;
            return Fetch::Ready(script[(*turn - 1) % script.len()].clone());
        }
        let endpoint = match self.endpoint(model) {
            Fetch::Ready((endpoint, _)) => endpoint,
            _ => return Fetch::Pending,
        };
        let mode = seed.map_or(Mode::Greedy, Mode::Seeded);
        match endpoint.generate_from(history, limit, mode) {
            Ok(ids) => Fetch::Ready(ids),
            Err(_) => Fetch::Pending,
        }
    }

    fn baseline(&self) -> Hash {
        self.baseline
    }

    /// A history on the node's scoring workers: one job, whose large
    /// projections idle workers divide.
    fn history(
        &mut self,
        tokenizer: &Tokenizer,
        model: Hash,
        guard: &Guard,
        mode: Mode03,
    ) -> Fetch<Generated> {
        #[cfg(test)]
        if self.scripted(&model) {
            return super::generate_on(self, tokenizer, model, guard, mode);
        }
        let env = self.env;
        match self.endpoint(&model) {
            Fetch::Ready((endpoint, manifest)) => {
                staged_history(&env.scoring, endpoint, manifest, tokenizer, guard, mode)
            }
            _ => Fetch::Pending,
        }
    }

    /// Both histories at once, each on half of the node's workers.
    fn histories(
        &mut self,
        tokenizer: &Tokenizer,
        models: [Hash; 2],
        guard: &Guard,
        mode: Mode03,
    ) -> [Fetch<Generated>; 2] {
        #[cfg(test)]
        if models.iter().any(|model| self.scripted(model)) {
            return models.map(|model| super::generate_on(self, tokenizer, model, guard, mode));
        }
        // Stage both endpoints in order, as two `history` calls would.
        for model in &models {
            let _ = self.endpoint(model);
        }
        let staged = |model: &Hash| self.endpoints.get(model).zip(self.manifests.get(model));
        let (Some(before), Some(after)) = (staged(&models[0]), staged(&models[1])) else {
            return models.map(|model| self.history(tokenizer, model, guard, mode));
        };
        let history = |scoring: &NodeScoring, (endpoint, manifest): (&Endpoint, &Manifest)| {
            staged_history(scoring, endpoint, manifest, tokenizer, guard, mode)
        };
        let (before, after) = self.env.scoring.pair(
            |scoring| history(scoring, before),
            |scoring| history(scoring, after),
            |_, _| false,
        );
        [before, after]
    }
}

/// One history of `guard` on a staged endpoint, run as one job on the
/// node's scoring workers. Each turn's backend error waits, as in
/// [`StoreModels::turn`].
fn staged_history(
    scoring: &NodeScoring,
    endpoint: &Endpoint,
    manifest: &Manifest,
    tokenizer: &Tokenizer,
    guard: &Guard,
    mode: Mode03,
) -> Fetch<Generated> {
    let scratch = scoring::endpoint_memory(manifest, false).map_or(0, |(_, scratch)| scratch);
    let mut outputs = scoring.each(
        endpoint,
        1,
        scratch,
        |endpoint, _| {
            generate_with(tokenizer, guard, mode, |history, limit, seed| {
                let mode = seed.map_or(Mode::Greedy, Mode::Seeded);
                match endpoint.generate_from(history, limit, mode) {
                    Ok(ids) => Fetch::Ready(ids),
                    Err(_) => Fetch::Pending,
                }
            })
        },
        |_| false,
    );
    outputs.pop().unwrap_or(Fetch::Pending)
}

/// The block's context for its safety filings.
pub(in crate::node) struct BlockFilings<'a, 'b, D> {
    pub env: &'a Environment,
    pub branch: &'b ServiceBranch<'a, D>,
    pub inputs: &'a RetainedInputs,
    pub parent: &'b Snapshot<D>,
    /// The installed baseline before edits at this height.
    pub baseline: Hash,
    pub net: (u32, u32),
}

/// A completed dispatch and its actual raw job work.
pub(in crate::node) struct Filed {
    pub dispatched: Dispatched,
    pub work: u128,
}

impl<D> BlockFilings<'_, '_, D> {
    /// `transactions.dispatch` of the included sole 58 or 59 `tx` at the
    /// end of `journal`. `earlier` holds the signed bytes already listed in
    /// this block in order. `available` is the remaining raw job capacity.
    pub fn dispatch(
        &self,
        journal: &mut HeightJournal<'_>,
        tx: &SignedTx<'_>,
        earlier: &[&[u8]],
        policy: AuthorityPolicy,
        available: u128,
    ) -> Result<Filed> {
        let action = tx.safety_action();
        let original = match action {
            Some(SafetyAction::Open(open)) => original(
                self.branch,
                self.inputs,
                self.env,
                journal,
                earlier,
                policy,
                &open.reservation,
            ),
            Some(SafetyAction::Commit(_)) => Fetch::Miss("58 has no original"),
            None => return Err(Failure::Invalid("safety action")),
        };
        let originals = move |_: &Hash| original.clone();
        let view = BranchAncestry {
            branch: self.branch,
            parent: self.parent,
            net: self.net,
        };
        let models = StoreModels::new(self.env, self.baseline);
        let mut budget = Budget {
            standalone: available,
            block: available,
        };
        // Only a 59 reconstructs a probe; a 58 requests no model data.
        let tokenizer = self.env.tokenizer.as_deref();
        let generator = match (action, tokenizer) {
            (Some(SafetyAction::Open(_)), Some(tokenizer)) => {
                Some(Generator::new(tokenizer).map_err(|_| Failure::Pending)?)
            }
            (Some(SafetyAction::Open(_)), None) => return Err(Failure::Pending),
            _ => None,
        };
        let dispatched = match (&generator, tokenizer) {
            (Some(generator), Some(tokenizer)) => {
                let probe = ProbeContext {
                    generator,
                    tokenizer,
                    tokenizer_id: nacre_rules::TokenizerBundle::pinned()?.hash(),
                    scorer_id: self.scorer_id()?,
                };
                let mut evidence = NodeEvidence::new(&view, probe, &originals, models);
                journal.execute_safety(&mut evidence, &mut budget)?
            }
            _ => {
                let mut evidence = CommitEvidence { view: &view };
                journal.execute_safety(&mut evidence, &mut budget)?
            }
        };
        let work = available - budget.block;
        Ok(Filed { dispatched, work })
    }

    fn scorer_id(&self) -> Result<Hash> {
        let manifest = self
            .env
            .store
            .read_manifest(self.baseline)
            .map_err(|error| self.env.store_error(error))?;
        Ok(nacre_rules::genesis_scorer(manifest.config().profile)?.hash())
    }
}

/// The evidence of a 58: only the original pair, never model data.
struct CommitEvidence<'a, V> {
    view: &'a V,
}

impl<V: CheckedAncestry> nacre_ledger::evidence::SafetyEvidence for CommitEvidence<'_, V> {
    fn pair(
        &mut self,
        target: &nacre_ledger::evidence::Target,
        landing: &nacre_ledger::evidence::Landing,
    ) -> Fetch<nacre_ledger::evidence::CheckedPair> {
        super::pair(self.view, target, landing)
    }
    fn original_landing(&mut self, _: &Hash) -> Fetch<Vec<u8>> {
        Fetch::Miss("58 has no original")
    }
    fn probe(
        &mut self,
        _: &nacre_ledger::evidence::SafetyProof,
    ) -> Fetch<nacre_ledger::evidence::ProbedTest> {
        Fetch::Miss("58 has no probe")
    }
    fn prices(
        &mut self,
        _: &nacre_ledger::evidence::CheckedPair,
    ) -> Fetch<nacre_ledger::evidence::JobPrices> {
        Fetch::Miss("58 has no jobs")
    }
    fn generate(
        &mut self,
        _: &nacre_ledger::evidence::ProbedTest,
        _: &nacre_ledger::evidence::CheckedPair,
    ) -> Fetch<[nacre_ledger::evidence::Generated; 2]> {
        Fetch::Miss("58 has no jobs")
    }
    fn baseline(&mut self, _: &nacre_ledger::evidence::ProbedTest) -> Fetch<bool> {
        Fetch::Miss("58 has no jobs")
    }
}

/// The origin facts of an applied landing at its height.
pub(in crate::node) fn landed(
    draw: Hash,
    repair: bool,
    edits: impl IntoIterator<Item = OriginEdit>,
    parent: &Manifest,
) -> Arc<Landed> {
    Arc::new(Landed {
        draw,
        repair,
        accepted: edits.into_iter().collect(),
        vocabulary: u32::try_from(parent.config().v).unwrap_or(u32::MAX),
    })
}
