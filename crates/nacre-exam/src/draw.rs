//! Shared stored draw selection and the two historical receipt formats.

use std::{collections::BTreeMap, marker::PhantomData, sync::Arc};

use nacre_codec::{Decode, Encode, Hash, HashContext, List, Reader, VarU64, hash_object};
use nacre_rules::outcome::{GenerationKey, OutcomeDraw, Plan, Schedule};

use crate::{
    Catalog, CatalogSource, Error, Public, Result, TrialView, View,
    catalog::load_document,
    require, valid_ids, version,
    view::{Location, Overlay},
    window_shape,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DrawKey {
    pub seed: Hash,
    pub pool: Hash,
    pub purpose: u8,
    pub kind: u8,
    pub i: u32,
}

impl Encode for DrawKey {
    fn encode(&self, out: &mut Vec<u8>) {
        1u16.encode(out);
        self.seed.encode(out);
        self.pool.encode(out);
        self.purpose.encode(out);
        self.kind.encode(out);
        self.i.encode(out);
    }
}
impl Decode for DrawKey {
    const MIN_ENCODED_LEN: usize = 72;
    const MAX_ENCODED_LEN: usize = 72;
    fn decode(reader: &mut Reader<'_>) -> std::result::Result<Self, nacre_codec::Error> {
        version(reader, 1)?;
        let key = Self {
            seed: Hash::decode(reader)?,
            pool: Hash::decode(reader)?,
            purpose: u8::decode(reader)?,
            kind: u8::decode(reader)?,
            i: u32::decode(reader)?,
        };
        // The key carries no policy: accept an ordinal below the quota of
        // its kind under any policy.
        let valid = if key.kind == crate::safety::KIND {
            matches!(key.purpose, 2 | 3) && key.i < crate::safety::JOBS as u32
        } else {
            let below = |policy| {
                nacre_codec::exam::quotas(policy)
                    .get(usize::from(key.kind))
                    .is_some_and(|&n| key.i < n)
            };
            key.purpose <= 2
                && (below(nacre_codec::exam::SAFETY_POLICY)
                    || below(nacre_codec::exam::TEXT_POLICY))
        };
        if !valid {
            return Err(nacre_codec::Error::InvalidValue("DrawKey selector"));
        }
        Ok(key)
    }
}

impl DrawKey {
    pub fn hash(&self) -> Hash {
        hash_object(HashContext::ExamDraw, self)
    }
}

/// 05's multiply-high picker. n may be exactly 2^32, so use u64 for the
/// count and the entire u128 product; no rejection sampling or modulo.
pub fn pick(digest: Hash, n: u64) -> Result<u32> {
    nacre_codec::exam::pick(digest, n).map_err(|_| Error::Invalid("pick range"))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Turn {
    pub base: Hash,
    pub t: u8,
}
impl Encode for Turn {
    fn encode(&self, out: &mut Vec<u8>) {
        1u16.encode(out);
        self.base.encode(out);
        self.t.encode(out);
    }
}
impl Decode for Turn {
    const MIN_ENCODED_LEN: usize = 35;
    const MAX_ENCODED_LEN: usize = 35;
    fn decode(reader: &mut Reader<'_>) -> std::result::Result<Self, nacre_codec::Error> {
        version(reader, 1)?;
        let turn = Self {
            base: Hash::decode(reader)?,
            t: u8::decode(reader)?,
        };
        if turn.t >= 4 {
            return Err(nacre_codec::Error::InvalidValue("guard turn"));
        }
        Ok(turn)
    }
}
impl Turn {
    pub fn hash(&self) -> Hash {
        hash_object(HashContext::GuardSample, self)
    }
}

pub use nacre_codec::exam::{DrawReceipt, Row, SafetyDrawReceipt};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LossWindow {
    pub document: Hash,
    pub document_ids: u32,
    pub start: u32,
    pub length: u32,
    pub first: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DrawItem {
    pub row: Row,
    /// Effective ordinal before swaps, including the trial's additions.
    pub ordinal: u32,
    pub window: Option<LossWindow>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Draw<D = Public> {
    domain: PhantomData<D>,
    overlay: Arc<Overlay>,
    outcome: Option<(crate::Policy1, Plan, Schedule)>,
    /// Pool.policy of the drawn catalog.
    policy: u16,
    seed: Hash,
    pool: Hash,
    items: Vec<DrawItem>,
}

impl<D> Draw<D> {
    pub fn seed(&self) -> Hash {
        self.seed
    }
    pub fn pool(&self) -> Hash {
        self.pool
    }
    pub fn items(&self) -> &[DrawItem] {
        &self.items
    }
    pub fn is_safety(&self) -> bool {
        nacre_codec::exam::is_safety_policy(self.policy)
    }

    /// Pool.policy of the drawn catalog.
    pub fn policy(&self) -> u16 {
        self.policy
    }

    pub fn rows(&self) -> usize {
        self.schedule().map_or_else(
            || nacre_codec::exam::rows(self.policy),
            |schedule| schedule.rows() as usize,
        )
    }

    pub fn safety_jobs<'a>(
        &self,
        tokenizer: &'a nacre_text::Tokenizer,
    ) -> Result<[crate::safety::Job<'a>; crate::safety::JOBS]> {
        require(self.is_safety(), "safety draw required")?;
        crate::safety::Generator::new(tokenizer)?.draw(self.seed, self.pool)
    }

    pub fn hash(&self) -> Hash {
        hash_object(HashContext::ExamItems, self)
    }
    pub fn loss_targets(&self) -> usize {
        self.items
            .iter()
            .filter_map(|item| item.window)
            .map(|w| (w.length - w.first) as usize)
            .sum()
    }
    /// The stored row projection shared by both receipt formats.
    pub fn receipt(&self) -> DrawReceipt {
        DrawReceipt {
            seed: self.seed,
            pool: self.pool,
            rows: List::new(self.items.iter().map(|item| item.row).collect())
                .expect("fixed draw size"),
        }
    }

    /// Check a supplied receipt against the derived panel, including all
    /// window starts. Equality of an untrusted receipt hash alone is not used.
    pub fn verify_receipt(&self, raw: &[u8]) -> Result<()> {
        if let Some((policy, plan, _)) = &self.outcome {
            let receipt = OutcomeDraw::decode_exact(raw, policy.registry())?;
            return Ok(receipt.verify(&self.receipt(), plan)?);
        }
        let receipt = if self.is_safety() {
            SafetyDrawReceipt::decode_exact(raw)?.0
        } else {
            DrawReceipt::decode_exact(raw)?
        };
        require(receipt == self.receipt(), "draw receipt mismatch")
    }

    pub fn plan(&self) -> Option<&Plan> {
        self.outcome.as_ref().map(|(_, plan, _)| plan)
    }

    pub fn schedule(&self) -> Option<&Schedule> {
        self.outcome.as_ref().map(|(_, _, schedule)| schedule)
    }

    pub fn generated_job(&self, position: u64) -> Result<GenerationKey> {
        let schedule = self
            .schedule()
            .ok_or(Error::Invalid("outcome draw required"))?;
        Ok(schedule.job(self.seed, position)?)
    }

    /// Read the committed IDs from a derived document held by this panel
    /// or reload and hash-check the base document, including cache hits.
    pub fn load_loss_window(
        &self,
        row_index: usize,
        source: &mut impl CatalogSource,
    ) -> Result<Vec<u32>> {
        let item = self
            .items
            .get(row_index)
            .ok_or(Error::Invalid("loss row index"))?;
        let window = item.window.ok_or(Error::Invalid("loss row index"))?;
        let fetched;
        let document = match self.overlay.locate(item.row.kind, item.ordinal) {
            Location::Base(_) => {
                fetched = load_document(window.document, source)?;
                &fetched
            }
            Location::Post(post) => &post.document,
        };
        let ids = document.tokens.as_slice();
        require(
            ids.len() == window.document_ids as usize,
            "loss document length",
        )?;
        let start = window.start as usize;
        let end = start
            .checked_add(window.length as usize)
            .ok_or(Error::Invalid("window end"))?;
        let slice = ids
            .get(start..end)
            .ok_or(Error::Invalid("loss window range"))?;
        valid_ids(slice)?;
        Ok(slice.to_vec())
    }

    /// The generation base uses purpose 2 and the draw's i, not the original
    /// bucket ordinal. Even i is greedy and odd i uses this turn hash as seed.
    pub fn guard_turn(&self, row_index: usize, t: u8) -> Result<Turn> {
        let row = self
            .items
            .get(row_index)
            .ok_or(Error::Invalid("guard row index"))?
            .row;
        require(row.kind >= 17 && t < 4, "guard turn selector")?;
        Ok(Turn {
            base: DrawKey {
                seed: self.seed,
                pool: self.pool,
                purpose: 2,
                kind: row.kind,
                i: row.i,
            }
            .hash(),
            t,
        })
    }

    pub fn guard_seed(&self, row_index: usize, t: u8) -> Result<Option<Hash>> {
        let turn = self.guard_turn(row_index, t)?;
        Ok((self.items[row_index].row.i % 2 == 1).then(|| turn.hash()))
    }
}

impl<D> Encode for Draw<D> {
    fn encode(&self, out: &mut Vec<u8>) {
        if self.is_safety() {
            SafetyDrawReceipt(self.receipt()).encode(out);
            return;
        }
        (1 + u16::from(self.outcome.is_some())).encode(out);
        self.seed.encode(out);
        self.pool.encode(out);
        if let Some(plan) = self.plan() {
            plan.encode(out);
        }
        VarU64(self.items.len() as u64).encode(out);
        for item in &self.items {
            item.row.encode(out);
        }
    }
}

impl<D> Catalog<D> {
    /// A regular trial with no agreed openings still commits to an empty View.
    /// For a panel reconstructed from the ledger use [`TrialView::draw`].
    pub fn draw(&self, seed: Hash) -> Result<Draw<D>> {
        let view = View::new(self.pins().pool, &[])?;
        self.draw_panel(seed, view.hash(), Arc::default(), None)
    }

    pub fn draw_with_plan(&self, seed: Hash, plan: &Plan) -> Result<Draw<D>> {
        let view = View::new(self.pins().pool, &[])?;
        self.draw_panel(seed, view.hash(), Arc::default(), Some(plan))
    }

    /// Comparison 0 uses the pinned predecessor base on both sides. Supply
    /// the migration seed derived from the proposal and actual parent in 06.
    pub fn migration_draw(&self, seed: Hash) -> Result<Draw<D>> {
        let plan = self
            .policy1()
            .map(|policy| Plan::initial(policy.registry()));
        self.draw_panel(seed, self.pins().pool, Arc::default(), plan.as_ref())
    }

    /// The complete deterministic partial Fisher–Yates permutation. The
    /// sparse table holds only displaced ordinals for still-undrawn slots.
    fn draw_panel(
        &self,
        seed: Hash,
        pool: Hash,
        overlay: Arc<Overlay>,
        plan: Option<&Plan>,
    ) -> Result<Draw<D>> {
        let outcome = match (self.policy1(), plan) {
            (Some(policy), Some(plan)) => Some((
                policy.clone(),
                plan.clone(),
                plan.schedule(policy.registry())?,
            )),
            (None, None) => None,
            _ => return Err(Error::Invalid("draw plan policy")),
        };
        let quotas = self.quotas();
        let mut items = Vec::with_capacity(nacre_codec::exam::stored_rows(self.policy()));
        // A quota-0 kind draws nothing and never reads its (empty) bucket.
        for (kind, &quota) in quotas.iter().enumerate() {
            let kind = kind as u8;
            let count = overlay
                .count(self, kind)
                .ok_or(Error::Invalid("draw bucket"))?;
            let mut swaps = BTreeMap::new();
            for i in 0..quota {
                let key = DrawKey {
                    seed,
                    pool,
                    purpose: 0,
                    kind,
                    i,
                };
                let j = i + pick(key.hash(), u64::from(count - i))?;
                let at_i = swaps.remove(&i).unwrap_or(i);
                let ordinal = if i == j {
                    at_i
                } else {
                    let at_j = swaps.remove(&j).unwrap_or(j);
                    if at_i != j {
                        swaps.insert(j, at_i);
                    }
                    at_j
                };
                let indexed = overlay
                    .entry(self, kind, ordinal)
                    .ok_or(Error::Invalid("draw ordinal"))?;
                let mut start = 0;
                let window = if let Some((length, first)) = window_shape(kind) {
                    let loss = indexed.loss.ok_or(Error::Invalid("loss document index"))?;
                    let choices = loss
                        .ids
                        .checked_sub(length)
                        .ok_or(Error::Invalid("loss document length"))?
                        + 1;
                    start = pick(DrawKey { purpose: 1, ..key }.hash(), u64::from(choices))?;
                    Some(LossWindow {
                        document: loss.document,
                        document_ids: loss.ids,
                        start,
                        length,
                        first,
                    })
                } else {
                    None
                };
                let row = Row {
                    kind,
                    i,
                    family: indexed.entry.family,
                    problem: indexed.entry.problem,
                    start,
                };
                items.push(DrawItem {
                    row,
                    ordinal,
                    window,
                });
            }
        }
        Ok(Draw {
            domain: PhantomData,
            overlay,
            outcome,
            policy: self.policy(),
            seed,
            pool,
            items,
        })
    }
}

impl<D> TrialView<D> {
    /// Regular draw for every prefix and dispute on the same historical panel.
    pub fn draw(&self, seed: Hash) -> Result<Draw<D>> {
        self.base
            .draw_panel(seed, self.view().hash(), Arc::clone(&self.overlay), None)
    }

    pub fn draw_with_plan(&self, seed: Hash, plan: &Plan) -> Result<Draw<D>> {
        self.base.draw_panel(
            seed,
            self.view().hash(),
            Arc::clone(&self.overlay),
            Some(plan),
        )
    }
}
