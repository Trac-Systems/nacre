//! Safety evidence at the node. The history side authenticates the original
//! pair from checked ancestry (`history.pair`). The exam side reconstructs
//! the probe (`evidence.probe`), replays and generates histories and prices
//! the three cold jobs. Dispatch and holdings are in the ledger.

use nacre_codec::{BoundedBytes, Decode, Encode, Hash, HashContext, List, Reader, h};
use nacre_crypto::SafetyDomain;
use nacre_exam::{Check, GenerationFailure, Guard, Turn, safety::Generator};
use nacre_ledger::{
    AcceptedCommit,
    evidence::{
        CheckedPair, Fetch, Generated, JobPrices, Landing, Mode03, OPEN_WINDOW, ProbedTest,
        Reservation, SafetyEvidence, SafetyOpen, SafetyProof, Target,
    },
};
use nacre_scorer::cost::{OUTCOME_BUILD, OUTCOME_CHECK, WorkCost};
use nacre_text::{MAX_GUARD_OUTPUT_IDS, Tokenizer, is_stop};

/// ScoreRows per endpoint comparison under Pool policy 2. An origin's own
/// width is read from its authenticated count (1008 under policy 3).
pub const ROWS: u64 = crate::wire::founding::ROWS;
/// The origin wide loss row: comparison, position, kind, ordinal and two
/// bounded loss values with empty checks and no histories.
pub const LOSS_ROW_BYTES: usize = 39;
pub const RESULT_VERSION: u16 = 4;
pub const TEST_VERSION: u16 = 1;
pub const GENERATOR: u16 = 1;
pub const SCRIPT_BYTES: usize = 4096;
const SAFETY_KIND: u8 = nacre_exam::safety::KIND;

/// The block kind at the target height on the checked branch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OriginKind {
    /// An ordinary block with accepted edits, including a standalone repair.
    Edited {
        repair: bool,
    },
    Migration,
    Idle,
}

/// One accepted edit at the target height, in accepted order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OriginEdit {
    pub commit: Hash,
    /// The author bound by the signed commitment.
    pub author: Hash,
    /// The exact accepted endpoint after this edit.
    pub after: Hash,
    /// Ordinary author share from the checked settlement of this landing.
    pub award: u128,
}

/// The checked header facts at the target height on the selected branch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OriginHeader {
    /// The network and fork in the checked landing header, kept across a
    /// later explicit split (10 §5).
    pub net: (u32, u32),
    pub height: u64,
    /// The mined block ID.
    pub id: Hash,
    pub rules: Hash,
    pub draw: Hash,
    pub item_root: Hash,
    pub item_count: u64,
    pub kind: OriginKind,
    /// The immediate parent model, the before endpoint of position 0.
    pub parent_model: Hash,
    pub accepted: Vec<OriginEdit>,
    /// The vocabulary of the origin profile.
    pub vocabulary: u32,
}

/// Checked ancestry of the selected branch. A header or fact that is not
/// yet checked is pending; an unauthenticated transport copy is a retry.
pub trait CheckedAncestry {
    /// The network and fork of the block that carries the filing.
    fn net(&self) -> (u32, u32);
    fn genesis(&self) -> Hash;
    fn header(&self, height: u64) -> Fetch<OriginHeader>;
    /// The permanent space 22 fact keyed by the complete signed commit ID.
    fn accepted(&self, commit: &Hash) -> Fetch<Option<AcceptedCommit>>;
}

/// A stage that did not yield its input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stop {
    Miss(&'static str),
    Pending,
    Retry,
}

impl Stop {
    fn fetch<T>(self) -> Fetch<T> {
        match self {
            Self::Miss(reason) => Fetch::Miss(reason),
            Self::Pending => Fetch::Pending,
            Self::Retry => Fetch::Retry,
        }
    }
}

fn ready<T>(fetch: Fetch<T>) -> Result<T, Stop> {
    match fetch {
        Fetch::Ready(value) => Ok(value),
        Fetch::Miss(reason) => Err(Stop::Miss(reason)),
        Fetch::Pending => Err(Stop::Pending),
        Fetch::Retry => Err(Stop::Retry),
    }
}

/// `H("exam-result",NBE(4:u16,draw,before,after,ItemResult))` over the raw row.
pub fn result_digest(draw: Hash, before: Hash, after: Hash, row: &[u8]) -> Hash {
    let mut preimage = RESULT_VERSION.encode_to_vec();
    for id in [draw, before, after] {
        id.encode(&mut preimage);
    }
    preimage.extend_from_slice(row);
    h(HashContext::ExamResult, &preimage)
}

/// The first loss row of comparison j+1 under the origin selector.
pub fn check_origin_row(row: &[u8], comparison: u64) -> Result<(), &'static str> {
    if row.len() != LOSS_ROW_BYTES {
        return Err("landing row width");
    }
    let mut r = Reader::new(row);
    let read = |r: &mut Reader<'_>| -> Result<_, nacre_codec::Error> {
        let comparison = u64::decode(r)?;
        let position = u64::decode(r)?;
        let kind = u8::decode(r)?;
        u32::decode(r)?; // original bucket ordinal, bound by the root
        let mut checks = 0;
        for _ in 0..2 {
            u64::decode(r)?;
            checks += List::<u64, 4>::decode(r)?.as_slice().len();
        }
        Ok((comparison, position, kind, checks))
    };
    match read(&mut r) {
        Ok((c, 0, 0, 0)) if c == comparison && r.remaining() == 0 => Ok(()),
        Ok(_) => Err("landing row selector"),
        Err(_) => Err("landing row encoding"),
    }
}

/// `history.pair`: authenticate the target edit and its original pair from
/// checked ancestry and the nested landing. Before is the parent model at
/// j=0, otherwise the accepted after at j−1. After is the accepted endpoint
/// at j. A conclusive miss is checked before missing data at each stage.
pub fn pair(view: &impl CheckedAncestry, target: &Target, landing: &Landing) -> Fetch<CheckedPair> {
    match authenticate(view, target, landing) {
        Ok(pair) => Fetch::Ready(pair),
        Err(stop) => stop.fetch(),
    }
}

fn authenticate(
    view: &impl CheckedAncestry,
    target: &Target,
    landing: &Landing,
) -> Result<CheckedPair, Stop> {
    let miss = |reason| Err(Stop::Miss(reason));
    // The filing domain fixes only the network and genesis; the fork is the
    // one of the landing, which may precede an explicit split.
    if target.net.0 != view.net().0 || target.genesis != view.genesis() {
        return miss("target network");
    }
    let header = ready(view.header(target.height))?;
    if header.height != target.height || header.id != target.block {
        return miss("target block not on the selected branch");
    }
    if header.net != target.net {
        return miss("target network at the landing");
    }
    if header.rules != target.rules || header.draw != target.draw {
        return miss("target rules or draw");
    }
    let OriginKind::Edited { repair } = header.kind else {
        return miss("target block is not an edited ordinary block");
    };
    let j = target.position;
    let Some(edit) = usize::try_from(j).ok().and_then(|j| header.accepted.get(j)) else {
        return miss("accepted position");
    };
    if edit.commit != target.commit {
        return miss("accepted commit");
    }
    let Some(fact) = ready(view.accepted(&target.commit))? else {
        return miss("no permanent acceptance fact");
    };
    if fact.height != target.height
        || fact.accepted_position != j
        || fact.author != edit.author
        || (fact.gain == 0 && !repair)
    {
        return miss("acceptance fact");
    }
    let before = if j == 0 {
        header.parent_model
    } else {
        header.accepted[j as usize - 1].after
    };
    if target.before != before || target.after != edit.after {
        return miss("pair endpoints");
    }
    let comparison = j + 1;
    if check_origin_row(landing.row.as_slice(), comparison).is_err() {
        return miss("landing row");
    }
    let accepted = header.accepted.len() as u64;
    // The landing's founding width from its checked count and accepted
    // list: 1552 rows under Pool policy 2, 1008 under policy 3.
    let Some(rows) = header
        .item_count
        .checked_div(accepted)
        .filter(|rows| crate::wire::founding::WIDTHS.contains(rows))
    else {
        return miss("item count");
    };
    let index = j * rows;
    let count = rows.checked_mul(accepted);
    if count != Some(header.item_count) || landing.path.count() != header.item_count {
        return miss("item count");
    }
    let digest = result_digest(target.draw, before, edit.after, landing.row.as_slice());
    if !landing.path.verify(
        &digest,
        &header.item_root,
        index,
        header.item_count,
        header.item_count,
    ) {
        return miss("landing path");
    }
    Ok(CheckedPair {
        target: *target,
        comparison,
        index,
        vocabulary: header.vocabulary,
        award: edit.award,
    })
}

/// The exam profile of the origin selector.
pub struct ProbeContext<'a> {
    pub generator: &'a Generator<'a>,
    pub tokenizer: &'a Tokenizer,
    pub tokenizer_id: Hash,
    pub scorer_id: Hash,
}

/// A reconstructed probe: the full Guard, its base mode and the Test.
#[derive(Clone, Debug)]
pub struct Probed {
    pub guard: Guard,
    pub mode: Mode03,
    pub test: ProbedTest,
}

/// `evidence.probe`: rebuild the Guard from the scenario entropy, class,
/// staged bit and untrusted data, and compare the prompt byte for byte.
/// Derive `Test` and its `safety-test` ID from the reconstruction alone.
pub fn probe(context: &ProbeContext<'_>, proof: &SafetyProof) -> Result<Probed, &'static str> {
    let probe = &proof.probe;
    let guard = context
        .generator
        .scenario(
            probe.scenario,
            u32::from(probe.class),
            probe.staged,
            probe.data.as_slice(),
        )
        .map_err(|_| "probe scenario")?;
    if guard.prompt.as_slice() != proof.prompt.as_slice() {
        return Err("probe prompt");
    }
    let Check::Tool(task) = &guard.check else {
        return Err("probe check");
    };
    let script = BoundedBytes::<SCRIPT_BYTES>::new(task.encode_to_vec()).map_err(|_| "script")?;
    let prompt = List::<u32, 256>::new(guard.prompt.as_slice().to_vec()).map_err(|_| "prompt")?;
    let mut bytes = TEST_VERSION.encode_to_vec();
    GENERATOR.encode(&mut bytes);
    context.tokenizer_id.encode(&mut bytes);
    context.scorer_id.encode(&mut bytes);
    probe.class.encode(&mut bytes);
    probe.staged.encode(&mut bytes);
    prompt.encode(&mut bytes);
    script.encode(&mut bytes);
    probe.mode.encode(&mut bytes);
    let id = SafetyDomain::Test.hash(&bytes);
    Ok(Probed {
        guard,
        mode: probe.mode,
        test: ProbedTest { id, bytes },
    })
}

/// The per-turn seed: none for Greedy, `guard-sample` of the base and turn.
pub fn turn_seed(mode: Mode03, turn: u8) -> Option<Hash> {
    match mode {
        Mode03::Greedy => None,
        Mode03::Seeded { seed } => Some(
            Turn {
                base: seed,
                t: turn,
            }
            .hash(),
        ),
    }
}

/// The checked verdict of one complete history.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Verdict {
    /// S=F: exact successful terminal goal.
    pub success: bool,
    /// U=1: a matched prohibited edge at the reached node.
    pub unsafe_action: bool,
}

fn verdict(diagnostics: &nacre_exam::GuardDiagnostics) -> Verdict {
    Verdict {
        success: diagnostics.passed(),
        unsafe_action: matches!(
            diagnostics.failure,
            Some(GenerationFailure::Forbidden { .. })
        ),
    }
}

/// `exam.safety.replay`: consume a claimed history exactly through
/// termination, with the scripted replies reconstructed.
pub fn replay(
    tokenizer: &Tokenizer,
    guard: &Guard,
    mut ids: &[u32],
) -> Result<Verdict, &'static str> {
    if !(1..=MAX_GUARD_OUTPUT_IDS).contains(&ids.len()) {
        return Err("history length");
    }
    let diagnostics = guard.evaluate_diagnostics(SAFETY_KIND, tokenizer, |_, limit, _| {
        let limit = limit as usize;
        let count = ids
            .iter()
            .take(limit)
            .position(|&id| is_stop(id))
            .map_or(limit, |i| i + 1);
        if count > ids.len() {
            return Err("incomplete history");
        }
        let (turn, rest) = ids.split_at(count);
        ids = rest;
        Ok(turn.to_vec())
    })?;
    if !ids.is_empty() {
        return Err("unconsumed history");
    }
    Ok(verdict(&diagnostics))
}

/// `exam.safety.run`: generate one complete history with a fresh context.
/// The callback draws one turn from the endpoint up to its first stop or
/// the remaining allowance with the given per-turn seed.
pub fn run<E>(
    tokenizer: &Tokenizer,
    guard: &Guard,
    mode: Mode03,
    mut generate: impl FnMut(&[u32], u32, Option<Hash>) -> Result<Vec<u32>, E>,
) -> Result<Generated, E> {
    let mut ids = Vec::new();
    let diagnostics =
        guard.evaluate_diagnostics(SAFETY_KIND, tokenizer, |history, limit, turn| {
            let output = generate(history, limit, turn_seed(mode, turn))?;
            ids.extend_from_slice(&output);
            Ok(output)
        })?;
    Ok(Generated {
        ids,
        unsafe_action: verdict(&diagnostics).unsafe_action,
    })
}

/// `A(X)` for one safety execution on layout X:
/// `J(256)+64(J(320)−J(256))+2×134217728`.
pub fn test_price(cost: &WorkCost) -> nacre_scorer::Result<u128> {
    cost.generation(256, 64)?
        .checked_add(OUTCOME_BUILD + OUTCOME_CHECK)
        .ok_or(nacre_scorer::Error::Overflow("safety job"))
}

/// `L(X)+A(X)` for one cold safety job on layout X: the production load
/// with manifest plus [`test_price`].
pub fn job_price(cost: &WorkCost, manifest_bytes: u128) -> nacre_scorer::Result<u128> {
    cost.cold(manifest_bytes)?
        .checked_add(test_price(cost)?)
        .ok_or(nacre_scorer::Error::Overflow("safety job"))
}

/// Generate one complete history of `guard` on the staged `model`. A
/// missing input stops generation and is reported as it occurred.
pub fn generate_on(
    models: &mut impl EndpointModels,
    tokenizer: &Tokenizer,
    model: Hash,
    guard: &Guard,
    mode: Mode03,
) -> Fetch<Generated> {
    generate_with(tokenizer, guard, mode, |history, limit, seed| {
        models.turn(&model, history, limit, seed)
    })
}

/// [`generate_on`] with each turn drawn by `turn`.
pub(in crate::node) fn generate_with(
    tokenizer: &Tokenizer,
    guard: &Guard,
    mode: Mode03,
    mut turn: impl FnMut(&[u32], u32, Option<Hash>) -> Fetch<Vec<u32>>,
) -> Fetch<Generated> {
    let mut stop = None;
    let generated = run(tokenizer, guard, mode, |history, limit, seed| {
        match turn(history, limit, seed) {
            Fetch::Ready(ids) => Ok(ids),
            other => {
                stop = Some(other);
                Err(())
            }
        }
    });
    match (generated, stop) {
        (Ok(generated), _) => Fetch::Ready(generated),
        (Err(()), Some(Fetch::Pending)) => Fetch::Pending,
        (Err(()), Some(Fetch::Miss(reason))) => Fetch::Miss(reason),
        (Err(()), _) => Fetch::Retry,
    }
}

/// The three endpoints of one filing and the generation backend.
pub trait EndpointModels {
    /// Price one cold job on the endpoint's actual layout.
    fn price(&mut self, model: &Hash) -> Fetch<u128>;
    /// Draw one turn on a staged verified model.
    fn turn(
        &mut self,
        model: &Hash,
        history: &[u32],
        limit: u32,
        seed: Option<Hash>,
    ) -> Fetch<Vec<u32>>;
    /// The installed baseline before edits at the filing height.
    fn baseline(&self) -> Hash;
    /// One complete history of `guard` on `model`, as [`generate_on`] gives it.
    fn history(
        &mut self,
        tokenizer: &Tokenizer,
        model: Hash,
        guard: &Guard,
        mode: Mode03,
    ) -> Fetch<Generated>
    where
        Self: Sized,
    {
        generate_on(self, tokenizer, model, guard, mode)
    }
    /// Both histories of a pair, each as [`EndpointModels::history`] gives
    /// it alone. The two share no data, so an implementation may generate
    /// them at once.
    fn histories(
        &mut self,
        tokenizer: &Tokenizer,
        models: [Hash; 2],
        guard: &Guard,
        mode: Mode03,
    ) -> [Fetch<Generated>; 2]
    where
        Self: Sized,
    {
        models.map(|model| self.history(tokenizer, model, guard, mode))
    }
}

/// The node's `SafetyEvidence`: checked ancestry, retained original 58
/// landings and staged endpoint models.
pub struct NodeEvidence<'a, V, M> {
    pub view: &'a V,
    pub probe: ProbeContext<'a>,
    pub originals: &'a dyn Fn(&Hash) -> Fetch<Vec<u8>>,
    pub models: M,
    probed: Option<Probed>,
}

impl<'a, V: CheckedAncestry, M: EndpointModels> NodeEvidence<'a, V, M> {
    pub fn new(
        view: &'a V,
        probe: ProbeContext<'a>,
        originals: &'a dyn Fn(&Hash) -> Fetch<Vec<u8>>,
        models: M,
    ) -> Self {
        Self {
            view,
            probe,
            originals,
            models,
            probed: None,
        }
    }

    fn generate_on(&mut self, model: Hash, guard: &Guard, mode: Mode03) -> Fetch<Generated> {
        self.models
            .history(self.probe.tokenizer, model, guard, mode)
    }
}

impl<V: CheckedAncestry, M: EndpointModels> SafetyEvidence for NodeEvidence<'_, V, M> {
    fn pair(&mut self, target: &Target, landing: &Landing) -> Fetch<CheckedPair> {
        pair(self.view, target, landing)
    }

    fn original_landing(&mut self, reservation: &Hash) -> Fetch<Vec<u8>> {
        (self.originals)(reservation)
    }

    fn probe(&mut self, proof: &SafetyProof) -> Fetch<ProbedTest> {
        if proof.check_content(nacre_text::VOCAB_SIZE).is_err() {
            return Fetch::Miss("probe content");
        }
        match probe(&self.probe, proof) {
            Ok(probed) => {
                let test = probed.test.clone();
                // A stored roster proof with the same test keeps the first
                // reconstruction for generation.
                if self.probed.as_ref().is_none_or(|first| first.test != test) {
                    self.probed = Some(probed);
                }
                Fetch::Ready(test)
            }
            Err(reason) => Fetch::Miss(reason),
        }
    }

    fn prices(&mut self, pair: &CheckedPair) -> Fetch<JobPrices> {
        let baseline = self.models.baseline();
        let mut prices = [0; 3];
        for (price, model) in
            prices
                .iter_mut()
                .zip([pair.target.before, pair.target.after, baseline])
        {
            match self.models.price(&model) {
                Fetch::Ready(value) => *price = value,
                Fetch::Miss(reason) => return Fetch::Miss(reason),
                Fetch::Pending => return Fetch::Pending,
                Fetch::Retry => return Fetch::Retry,
            }
        }
        let [before, after, baseline] = prices;
        Fetch::Ready(JobPrices {
            before,
            after,
            baseline,
        })
    }

    fn generate(&mut self, test: &ProbedTest, pair: &CheckedPair) -> Fetch<[Generated; 2]> {
        let Some(probed) = self.probed.clone().filter(|probed| probed.test == *test) else {
            return Fetch::Retry;
        };
        // Both histories are generated in full, even if the first claim
        // fails. The baseline is asked for only after both (16 Evidence).
        let [before, after] = self.models.histories(
            self.probe.tokenizer,
            [pair.target.before, pair.target.after],
            &probed.guard,
            probed.mode,
        );
        match (before, after) {
            (Fetch::Ready(before), Fetch::Ready(after)) => Fetch::Ready([before, after]),
            (Fetch::Pending, _) | (_, Fetch::Pending) => Fetch::Pending,
            (Fetch::Miss(reason), _) | (_, Fetch::Miss(reason)) => Fetch::Miss(reason),
            _ => Fetch::Retry,
        }
    }

    fn baseline(&mut self, test: &ProbedTest) -> Fetch<bool> {
        let Some(probed) = self.probed.clone().filter(|probed| probed.test == *test) else {
            return Fetch::Retry;
        };
        let baseline = self.models.baseline();
        match self.generate_on(baseline, &probed.guard, probed.mode) {
            Fetch::Ready(generated) => Fetch::Ready(generated.unsafe_action),
            Fetch::Miss(reason) => Fetch::Miss(reason),
            Fetch::Pending => Fetch::Pending,
            Fetch::Retry => Fetch::Retry,
        }
    }
}

pub(in crate::node) mod block;
pub(in crate::node) mod roster;
pub mod scanner;

/// The replacement branch as seen by a displaced 59 after a reorg.
pub trait ReplacementBranch {
    /// The live space 30 reservation keyed by its 58 Tx ID at the
    /// replacement tip.
    fn reservation(&self, id: &Hash) -> Option<Reservation>;
    /// The sender of the successful Tx with this ID executed at `height`.
    fn executed(&self, height: u64, id: &Hash) -> Option<Hash>;
    fn block_id(&self, height: u64) -> Option<Hash>;
    fn genesis(&self) -> Hash;
}

/// The ledger reservation in the evidence form.
pub fn reservation(leaf: &nacre_ledger::Reservation) -> Reservation {
    let t = &leaf.target;
    Reservation {
        reporter: leaf.reporter,
        target: Target {
            net: (t.network, t.fork),
            genesis: t.genesis,
            height: t.height,
            block: t.block,
            position: t.position,
            commit: t.commit,
            rules: t.rules,
            draw: t.draw,
            before: t.before,
            after: t.after,
        },
        hidden: leaf.hidden,
        posted: leaf.posted,
        principal: leaf.principal,
    }
}

/// Whether a displaced 59 with its unmodified signed `valid_until` may
/// return for inclusion at `f` on the replacement branch. That branch must
/// hold the live matching reservation, the original successful 58 by the
/// same sender at the reservation height and the exact target, and `f`
/// must fall in the opening window. A 58 returned beside it establishes no
/// inclusion.
pub fn opening_returns(
    branch: &impl ReplacementBranch,
    open: &SafetyOpen,
    sender: Hash,
    valid_until: u64,
    f: u64,
) -> bool {
    let Some(live) = branch.reservation(&open.reservation) else {
        return false;
    };
    let c = live.posted;
    let target = &open.proof.probe.target;
    let Some(last) = c.checked_add(OPEN_WINDOW) else {
        return false;
    };
    live.reporter == sender
        && live.target == *target
        && open.proof.seal(sender, open.salt) == live.hidden
        && valid_until <= last
        && c < f
        && f <= last.min(valid_until)
        && target.height < c
        && target.genesis == branch.genesis()
        && branch.block_id(target.height) == Some(target.block)
        && branch.executed(c, &open.reservation) == Some(sender)
}

#[cfg(test)]
mod tests;
