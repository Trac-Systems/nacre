//! Prepare block inputs from the published checked branch.

use super::*;
use crate::{BlockVersion, HeaderEnvelope};
use nacre_codec::VarU64;
use nacre_ledger::{BlockContext, BlockKind, HeightClose, HeightJournal};
use nacre_rules::admission::EnrollmentContext;
use queue::RegistrationQueue;
use std::borrow::Cow;
use std::sync::{Mutex, MutexGuard};
use transactions::{Room, TransactionBudget, TransactionOutcome, TransactionQueue};

#[path = "producer/activation.rs"]
mod activation;
#[path = "producer/decision.rs"]
pub(super) mod decision;
#[path = "producer/queue.rs"]
pub(super) mod queue;
#[path = "producer/scored.rs"]
pub(super) mod scored;
#[path = "producer/transactions.rs"]
pub(super) mod transactions;

/// One keyless child carrying selected signed transactions. The
/// header has a zero nonce and every root comes from the production journal.
pub struct TransactionTemplate {
    pub input: BlockInput,
    pub parent: BranchSnapshot,
    pub work_key: Hash,
    /// Successful signed registration IDs.
    pub registered: Vec<Hash>,
    pub transactions: TransactionOutcome,
}

/// Authenticated sibling and the monetary effects of a paid first-position filing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FilingReview {
    pub target: Hash,
    pub comparison: u64,
    /// The row position in its comparison: below 1544 under policy 0, any
    /// stored or generated position of the frozen schedule under policy 1.
    pub position: u64,
    pub index: u64,
    pub proof_bytes: usize,
    pub producer: Hash,
    pub bond: u128,
    pub origin_window: u64,
    pub fee: nacre_ledger::TransactionQuote,
    pub terms: nacre_ledger::FilingTerms,
}

/// Body bytes after the transaction list: no transition, no improvement and
/// no items.
const ORDINARY_SUFFIX: [u8; 3] = [0, 0, 0];
/// The same for BlockBody 8: no transition, improvement, repair, items or
/// coverage page.
const FOUNDING_SUFFIX: [u8; 5] = [0; 5];

/// The ordinary body suffix of a block version.
fn ordinary_suffix(version: BlockVersion) -> &'static [u8] {
    match version {
        BlockVersion::Founding => &FOUNDING_SUFFIX,
        BlockVersion::Prepared | BlockVersion::Active => &ORDINARY_SUFFIX,
    }
}

/// The two tag-55 forms (08 §6.5), selected by the checked parent's rules.
enum Evidence<'a> {
    /// Policy 0: the public ItemDispute 2 with its row and path.
    Legacy(body::Item, nacre_codec::ListProof),
    /// Policy 1: the 08 §6.5 compact Filing 1.
    Compact(nacre_ledger::CompactFiling<'a>),
}

/// The reviewed row and the length of its full public proof.
#[derive(Clone, Copy)]
struct Located {
    comparison: u64,
    position: u64,
    index: u64,
    proof_bytes: usize,
}

/// `Filing = 1:u16, block, result, path` from a public ItemDispute 3 whose
/// ItemResult is `item_bytes` long, with `result = H(ExamResult, 3:u16 ‖
/// draw ‖ before ‖ after ‖ item)`: the bytes the chain/dispute dry run
/// derives from the same proof (13:472–480, 08 §6.5).
fn compact_action(
    public: &[u8],
    item_bytes: usize,
    draw: Hash,
    before: Hash,
    after: Hash,
    result_version: u16,
) -> Vec<u8> {
    let (block, rest) = public[2..].split_at(32);
    let (item, path) = rest.split_at(item_bytes);
    let mut result = nacre_codec::Hasher::new(nacre_codec::HashContext::ExamResult);
    for part in [
        &result_version.to_le_bytes()[..],
        &draw,
        &before,
        &after,
        item,
    ] {
        result.update(part);
    }
    let mut action = Vec::with_capacity(66 + path.len());
    1u16.encode(&mut action);
    action.extend_from_slice(block);
    action.extend_from_slice(&result.finalize());
    action.extend_from_slice(path);
    action
}

/// One publisher and archive shared by staging and scoped preview reads.
pub(super) struct CatalogAccess<S>(Mutex<CatalogArchive<S>>);

impl<S> CatalogAccess<S> {
    pub fn new(archive: CatalogArchive<S>) -> Self {
        Self(Mutex::new(archive))
    }

    pub fn reader(&self) -> Result<MutexGuard<'_, CatalogArchive<S>>> {
        self.0.lock().map_err(|_| Failure::Pending)
    }

    /// Fetch each object of a published view under its own catalog guard.
    pub fn preview_source(&self) -> impl CatalogSource + '_
    where
        S: CatalogSource,
    {
        |key, max_bytes| {
            self.reader()
                .map_err(|error| archive::catalog_io(std::io::Error::other(error)))?
                .fetch(key, max_bytes)
        }
    }

    pub fn writer(&mut self) -> &mut CatalogArchive<S> {
        self.0.get_mut().expect("catalog archive lock")
    }

    pub fn sync(&mut self) -> Result<()> {
        self.writer().sync()
    }

    #[cfg(test)]
    pub fn publisher_mut(&mut self) -> &mut S {
        self.writer().publisher_mut()
    }

    #[cfg(any(test, feature = "fixture-replay"))]
    pub fn clone(&self) -> CatalogArchive<S>
    where
        S: Clone,
    {
        self.reader().expect("catalog archive lock").clone()
    }
}

#[cfg(test)]
impl<S: CatalogSource> CatalogSource for CatalogAccess<S> {
    fn fetch(
        &mut self,
        key: nacre_exam::ObjectKey,
        max_bytes: usize,
    ) -> nacre_exam::Result<Option<Vec<u8>>> {
        self.writer().fetch(key, max_bytes)
    }

    fn fetch_metered(
        &mut self,
        key: nacre_exam::ObjectKey,
        max_bytes: usize,
        budget: &mut dyn nacre_exam::CatalogReadBudget,
    ) -> nacre_exam::Result<Option<Vec<u8>>> {
        self.writer().fetch_metered(key, max_bytes, budget)
    }

    fn stage_copy_metered(
        &mut self,
        key: nacre_exam::ObjectKey,
        max_bytes: usize,
        budget: &mut dyn nacre_exam::CatalogReadBudget,
    ) -> nacre_exam::Result<Option<nacre_exam::CatalogCopy>> {
        self.writer().stage_copy_metered(key, max_bytes, budget)
    }

    fn admit(&mut self, object: nacre_exam::StagedObject) -> nacre_exam::Result<()> {
        self.writer().admit(object)
    }

    fn retain(&mut self, object: nacre_exam::StagedObject, raw: &[u8]) -> nacre_exam::Result<()> {
        self.writer().retain(object, raw)
    }
}

impl<S: CatalogSource, D: Clone> Coordinator<S, D> {
    /// Authenticate the retained, mined sibling and preflight both monetary
    /// outcomes in a keyless ordinary replacement of the exact current head.
    pub fn review_filing(
        &self,
        expected: At,
        tx: &nacre_ledger::UnsignedTx<'_>,
        payer_proof: Option<&nacre_ledger::Proof>,
    ) -> Result<FilingReview> {
        let pin = self.read(Select::Head)?;
        require(pin.at() == expected, "stale filing parent")?;
        let order = preview_order(&pin)?;
        self.review_filing_on(
            &order,
            &pin.entry.state,
            expected,
            tx,
            payer_proof,
            |target| {
                self.inputs
                    .check_load(target, self.env.capacity_source.as_ref())?;
                self.inputs
                    .load(target)
                    .map_err(|error| self.env.input_error(error))
            },
        )
    }

    /// The review on the published parent at `expected`. `load` returns the
    /// retained input of the named sibling.
    pub(super) fn review_filing_on(
        &self,
        order: &BlockHistory,
        parent: &Snapshot<D>,
        expected: At,
        tx: &nacre_ledger::UnsignedTx<'_>,
        payer_proof: Option<&nacre_ledger::Proof>,
        load: impl FnOnce(&Hash) -> Result<BlockInput>,
    ) -> Result<FilingReview> {
        let height = expected.height.checked_add(1).ok_or(crate::ARITHMETIC)?;
        require(tx.valid_until() == height, "late filing")?;
        require(tx.tip() == 0 && tx.tags() == [55], "filing transaction")?;
        let proof = tx
            .dispute_proof()
            .ok_or(Failure::Invalid("filing action"))?;
        // 08 §11.6: the checked rules of the filing height select the form.
        let (target, evidence) = if parent.rules.terms.is_active() {
            let compact = nacre_ledger::CompactFiling::decode_exact(proof)
                .map_err(|_| Failure::Invalid("filing action"))?;
            (compact.block, Evidence::Compact(compact))
        } else {
            let (target, item, path) = filing::read_proof(proof)?;
            require(filing::evidence_bounds(&item, &path), "filing position")?;
            (target, Evidence::Legacy(item, path))
        };
        let input = load(&target)?;
        let header = match evidence {
            Evidence::Legacy(..) => BlockHeader::decode_filing(&input.header, &parent.rules.order)?,
            // The compact claim authenticates the whole v7 envelope below.
            Evidence::Compact(_) => HeaderEnvelope::decode_framed(&input.header)?
                .fields()
                .clone(),
        };
        require(header.height >= height, "late filing")?;
        require(
            header.height == height && header.parent == expected.block_id,
            "filing parent",
        )?;
        require(header.bond > 0, "unbacked filing")?;
        let (net, rejection) = self.env.domain(order, parent)?;
        if rejection.is_some() || parent.upgrades.due(height).is_some() {
            return Err(Failure::Unsupported);
        }
        let (trial, terms) = order.opening()?;
        Window::opening_limits(&parent.rules, terms, parent)?;
        let journal = ordinary_journal(order, parent, net, trial)?;
        let mut source = self.source.reader()?;
        let (claim, mined, located) = match evidence {
            Evidence::Legacy(item, path) => {
                let (claim, mined) = filing::Claim::read(
                    &self.env,
                    order,
                    parent,
                    &input,
                    proof,
                    &mut *source,
                    true,
                )?;
                let located = Located {
                    comparison: item.comparison,
                    position: item.position.into(),
                    index: path.index(),
                    proof_bytes: proof.len(),
                };
                (claim, mined, located)
            }
            Evidence::Compact(compact) => {
                let (claim, mined, located) = self.review_compact(
                    order,
                    parent,
                    net,
                    &input,
                    (compact, proof),
                    &mut *source,
                )?;
                (claim, Some(mined), located)
            }
        };
        let mined = mined.ok_or(Failure::Invalid("unbacked filing"))?;
        let (fee, terms, signed_len) =
            journal.quote_filing(tx, payer_proof, &mined, claim.terms)?;
        let room = Room::new(
            parent,
            &journal,
            // Body version and empty registration list.
            2 + 1 + ordinary_suffix(BlockVersion::for_parameters(&order.active().parameters)).len(),
            0,
            &[order.ordinary_wire_limits()?],
        )?;
        require(
            room.count > 0 && (signed_len as u128) < room.bytes,
            "filing block room",
        )?;
        let (work, _) = claim.charge()?;
        require(work <= next_score_budget(parent)?, "filing work budget")?;
        Ok(FilingReview {
            target,
            comparison: located.comparison,
            position: located.position,
            index: located.index,
            proof_bytes: located.proof_bytes,
            producer: header.producer,
            bond: header.bond,
            origin_window: parent.rules.order.get("Finality"),
            fee,
            terms,
        })
    }

    /// 08 §11.6: authenticate a policy-1 or founding compact filing exactly
    /// as dispatch resolves it, regenerate the full public ItemDispute 3 or 4
    /// from the authenticated row and require the signed Filing to be the one
    /// the chain/dispute dry run derives from that proof.
    fn review_compact(
        &self,
        order: &BlockHistory,
        parent: &Snapshot<D>,
        net: Net,
        input: &BlockInput,
        (compact, signed): (nacre_ledger::CompactFiling<'_>, &[u8]),
        source: &mut impl CatalogSource,
    ) -> Result<(filing::Claim, nacre_ledger::MinedSibling, Located)> {
        use policy1::{sibling, transition::DecodePath};

        let target = filing::compact_target(&self.env, order, parent, None, compact)?;
        let located = Located {
            comparison: target.comparison,
            position: target.position,
            index: target.index(),
            proof_bytes: 0,
        };
        let path = nacre_codec::ListProof::decode_exact(compact.path)?;
        let memory = capacity::MemoryAllowance::sample(self.env.capacity_source.as_ref())?;
        let (claim, mined) = filing::Claim::read_compact(
            &self.env, order, parent, input, target, &path, source, memory,
        )?;

        // Frame the authenticated sibling again to borrow the committed row.
        // A migration height was refused above, so the form is the landing's:
        // the frozen schedule under policy 1, the founding wide rows without
        // a Plan otherwise.
        let envelope = HeaderEnvelope::decode_framed(&input.header)?;
        let header = envelope.fields();
        let (landing, _) = order.landing()?.ok_or(Failure::Invalid("filing landing"))?;
        let founding = parent.rules.terms.safety().is_some();
        let frozen = if founding {
            None
        } else {
            Some(
                parent
                    .windows
                    .get(&landing.heights.a)
                    .and_then(|window| window.outcome())
                    .ok_or(Failure::Pending)?,
            )
        };
        let model = parent.release.point.model;
        memory.check(
            self.env
                .store
                .manifest_read_memory(model)
                .map_err(|error| self.env.store_error(error))?,
        )?;
        let manifest = self
            .env
            .store
            .read_manifest(model)
            .map_err(|error| self.env.store_error(error))?;
        let decode = DecodePath::select::<D>(
            &envelope,
            order.active(),
            &parent.rules,
            None,
            net.fork_id(),
        )?;
        let starts = order
            .registrations()?
            .into_iter()
            .map(|(trial, start)| (trial.heights.a, start))
            .collect();
        let form = frozen.map_or(sibling::Form::Safety, |frozen| {
            sibling::Form::Regular(frozen.schedule())
        });
        let bounds = sibling::Context {
            path: &decode,
            form,
            parent_manifest: &manifest,
        }
        .bounds(order, parent, header, &starts)?;
        let framed = sibling::Framed::read(
            &input.body,
            header,
            &decode.rules,
            &starts,
            bounds,
            form,
            &input.payloads,
        )?;
        let row = framed.check_rows(header, model, located.index)?.raw();

        // ItemDispute = 3:u16, block, ItemResult 3, path (05:1989–2015), or
        // ItemDispute 4 with its version 4 exam-result on a founding network.
        let (dispute, result) = if founding {
            (
                nacre_codec::exam::SAFETY_DISPUTE_VERSION,
                nacre_codec::exam::SAFETY_RESULT_VERSION,
            )
        } else {
            (3, 3)
        };
        let mut public = Vec::with_capacity(34 + row.len() + compact.path.len());
        dispute.encode(&mut public);
        compact.block.encode(&mut public);
        public.extend_from_slice(row);
        path.encode(&mut public);
        let action = compact_action(
            &public,
            row.len(),
            mined.draw,
            mined.before,
            mined.after,
            result,
        );
        require(action == signed, "filing action")?;
        Ok((
            claim,
            mined,
            Located {
                proof_bytes: public.len(),
                ..located
            },
        ))
    }

    /// Prepare a zero-nonce keyless child without registrations or transactions.
    /// Returns the input, its parent snapshot and the branch-derived work key.
    pub fn prepare_empty_block(
        &self,
        expected_head: BranchSnapshot,
        producer: Hash,
        time_ms: u64,
    ) -> Result<(BlockInput, BranchSnapshot, Hash)> {
        let (input, head, key, _) = self.prepare_registration_block_with_budget(
            expected_head,
            producer,
            time_ms,
            [],
            0,
            0,
        )?;
        Ok((input, head, key))
    }

    /// Preview a keyless child with no transactions and a bounded batch of
    /// signed commitments. Returns the input, parent, work key and successful
    /// signed IDs. All enrollment effects are private to the
    /// preview. Each call selects again on the expected published head.
    pub fn prepare_registration_block<'a>(
        &self,
        expected_head: BranchSnapshot,
        producer: Hash,
        time_ms: u64,
        signed: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<(BlockInput, BranchSnapshot, Hash, Vec<Hash>)> {
        self.prepare_registration(expected_head, producer, time_ms, signed, None)
    }

    /// Preview with caller-selected local limits on attempted records and their
    /// total signed bytes, counting each duplicate. Exhaustion returns
    /// `Failure::StagingCapacity`. The branch still supplies all consensus limits.
    pub fn prepare_registration_block_with_budget<'a>(
        &self,
        expected_head: BranchSnapshot,
        producer: Hash,
        time_ms: u64,
        signed: impl IntoIterator<Item = &'a [u8]>,
        max_entries: usize,
        max_bytes: usize,
    ) -> Result<(BlockInput, BranchSnapshot, Hash, Vec<Hash>)> {
        self.prepare_registration(
            expected_head,
            producer,
            time_ms,
            signed,
            Some((max_entries, max_bytes)),
        )
    }

    /// Preview a keyless ordinary child with a bounded batch of signed
    /// registrations followed by supplied signed transactions. Registrations
    /// are enrolled and charged first. Transactions then run in consensus
    /// order through the production inclusion and execution owners, and the
    /// finished template is replayed from the exact published parent. Local
    /// intake limits come from measured memory.
    pub fn prepare_transaction_block<'a>(
        &self,
        expected_head: BranchSnapshot,
        producer: Hash,
        time_ms: u64,
        registrations: impl IntoIterator<Item = &'a [u8]>,
        transactions: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<TransactionTemplate> {
        let mut transactions = transactions.into_iter().peekable();
        let queue = if transactions.peek().is_some() {
            TransactionQueue::from_attempts(transactions, TransactionBudget::measured()?)?
        } else {
            TransactionQueue::empty()
        };
        self.prepare_ordinary(
            expected_head,
            producer,
            time_ms,
            registrations,
            None,
            &queue,
        )
    }

    /// Preview a keyless founding child that lists a coverage page for the
    /// stored `candidate` model after the supplied transactions (16
    /// Coverage and availability). The page starts at the parent's checked
    /// prefix of the candidate and runs on the post-Tx roster; its
    /// supplement is carried under the candidate's model ID.
    pub fn prepare_coverage_block<'a>(
        &self,
        expected_head: BranchSnapshot,
        producer: Hash,
        time_ms: u64,
        candidate: Hash,
        transactions: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<TransactionTemplate> {
        let mut transactions = transactions.into_iter().peekable();
        let queue = if transactions.peek().is_some() {
            TransactionQueue::from_attempts(transactions, TransactionBudget::measured()?)?
        } else {
            TransactionQueue::empty()
        };
        self.prepare_ordinary_with(
            expected_head,
            producer,
            time_ms,
            [],
            None,
            &queue,
            Some(candidate),
        )
    }

    /// Preview with caller-selected local limits on attempted registration
    /// records and bytes and on attempted transaction records and bytes,
    /// counting each duplicate. Exhaustion returns `Failure::StagingCapacity`.
    #[allow(clippy::too_many_arguments, reason = "explicit local preview limits")]
    pub fn prepare_transaction_block_with_budget<'a>(
        &self,
        expected_head: BranchSnapshot,
        producer: Hash,
        time_ms: u64,
        registrations: impl IntoIterator<Item = &'a [u8]>,
        transactions: impl IntoIterator<Item = &'a [u8]>,
        max_registrations: usize,
        max_registration_bytes: usize,
        budget: TransactionBudget,
    ) -> Result<TransactionTemplate> {
        let queue = TransactionQueue::from_attempts(transactions, budget)?;
        self.prepare_ordinary(
            expected_head,
            producer,
            time_ms,
            registrations,
            Some((max_registrations, max_registration_bytes)),
            &queue,
        )
    }

    fn prepare_registration<'a>(
        &self,
        expected_head: BranchSnapshot,
        producer: Hash,
        time_ms: u64,
        signed: impl IntoIterator<Item = &'a [u8]>,
        budget: Option<(usize, usize)>,
    ) -> Result<(BlockInput, BranchSnapshot, Hash, Vec<Hash>)> {
        let template = self.prepare_ordinary(
            expected_head,
            producer,
            time_ms,
            signed,
            budget,
            &TransactionQueue::empty(),
        )?;
        Ok((
            template.input,
            template.parent,
            template.work_key,
            template.registered,
        ))
    }

    fn prepare_ordinary<'a>(
        &self,
        expected_head: BranchSnapshot,
        producer: Hash,
        time_ms: u64,
        signed: impl IntoIterator<Item = &'a [u8]>,
        budget: Option<(usize, usize)>,
        transactions: &TransactionQueue<'_>,
    ) -> Result<TransactionTemplate> {
        self.prepare_ordinary_with(
            expected_head,
            producer,
            time_ms,
            signed,
            budget,
            transactions,
            None,
        )
    }

    #[allow(clippy::too_many_arguments, reason = "explicit preview inputs")]
    fn prepare_ordinary_with<'a>(
        &self,
        expected_head: BranchSnapshot,
        producer: Hash,
        time_ms: u64,
        signed: impl IntoIterator<Item = &'a [u8]>,
        budget: Option<(usize, usize)>,
        transactions: &TransactionQueue<'_>,
        page: Option<Hash>,
    ) -> Result<TransactionTemplate> {
        let pin = self.read(Select::Head)?;
        let head = pin.snapshot();
        if head != expected_head {
            return Err(Failure::WrongBranch);
        }
        let order = preview_order(&pin)?;
        let parent = &pin.entry.state;
        let height = head.head.height.checked_add(1).ok_or(crate::ARITHMETIC)?;
        let queue = if let Some((entries, bytes)) = budget {
            RegistrationQueue::from_attempts(signed, entries, bytes)?
        } else {
            let mut signed = signed.into_iter();
            if let Some(first) = signed.next() {
                let (entries, bytes) = queue::limits_for_memory(queue::measure_memory()?);
                RegistrationQueue::from_attempts(
                    std::iter::once(first).chain(signed),
                    entries,
                    bytes,
                )?
            } else {
                RegistrationQueue::new(0, 0)
            }
        };
        if parent.upgrades.due(height).is_some() {
            require(page.is_none(), "coverage page height")?;
            let history = ServiceBranch {
                order: &order,
                nodes: &self.nodes,
                lookback: None,
                provisional: None,
            };
            let (input, transactions) =
                self.assemble_activation(&history, parent, producer, time_ms, transactions)?;
            return Ok(TransactionTemplate {
                input,
                parent: head,
                work_key: order.next_work_key()?,
                registered: Vec::new(),
                transactions,
            });
        }
        let (input, registered, transactions) = self.assemble_ordinary(
            &order,
            &pin.entry.state,
            producer,
            time_ms,
            &queue,
            transactions,
            page,
        )?;
        Ok(TransactionTemplate {
            input,
            parent: head,
            work_key: order.next_work_key()?,
            registered,
            transactions,
        })
    }

    /// The verified supplement of a page for the stored `candidate`: its
    /// complete Manifest and the target-minus-P chunks, starting at the
    /// parent's checked prefix of the candidate.
    fn page_supplement(
        &self,
        order: &BlockHistory,
        parent: &Snapshot<D>,
        candidate: Hash,
    ) -> Result<(coverage::Page, Vec<u8>, coverage::Supplement)> {
        let store = &self.env.store;
        let manifest = |model| {
            store
                .read_manifest(model)
                .map_err(|error| self.env.store_error(error))
        };
        let (base, target) = (manifest(parent.release.point.model)?, manifest(candidate)?);
        let chunks = coverage::missing_chunks(&base, &target)?
            .into_iter()
            .map(|(digest, elements)| {
                let bytes = store
                    .read_field(digest, elements)
                    .map_err(|error| self.env.store_error(error))?;
                Ok(nacre_store::Chunk::new(bytes)?)
            })
            .collect::<Result<Vec<_>>>()?;
        let (raw, mut page) = coverage::encode_supplement(&target, &chunks)?;
        let ledger = parent.ledger.ledger();
        let key = safety::roster::interpreters(&target)?.key(candidate);
        page.from = coverage::Prefixes::prefix(ledger, &key, ledger.behavior()?.count)?;
        let chunks = parent
            .rules
            .order
            .capacity()
            .chunk_limits(parent.capacity.exponents());
        let room = coverage::SupplementRoom {
            payload: order.ordinary_wire_limits()?.payload,
            positions: chunks.positions,
            bytes: chunks.bytes,
        };
        let supplement = coverage::read_supplement(&base, &page, &raw, room)?;
        Ok((page, raw, supplement))
    }

    #[allow(clippy::too_many_arguments, reason = "explicit preview inputs")]
    fn assemble_ordinary(
        &self,
        order: &BlockHistory,
        parent: &Snapshot<D>,
        producer: Hash,
        time_ms: u64,
        queue: &RegistrationQueue<'_>,
        transactions: &TransactionQueue<'_>,
        page: Option<Hash>,
    ) -> Result<(BlockInput, Vec<Hash>, TransactionOutcome)> {
        let (net, rejection) = self.env.domain(order, parent)?;
        let height = order
            .height()
            .checked_add(1)
            .ok_or(Failure::Invalid("height"))?;
        require(
            rejection.is_none() && parent.upgrades.due(height).is_none(),
            "scheduled transition",
        )?;
        require(
            parent.capacity.exponents() == order.live_capacity(),
            "branch capacity",
        )?;
        let active = order.active();
        let rules = &parent.rules;
        let (trial, terms) = order.opening()?;
        let starts = order
            .registrations()?
            .into_iter()
            .map(|(_, terms)| (terms.heights.start, terms))
            .collect();
        let version = BlockVersion::for_parameters(&active.parameters);
        let prepared = match version {
            BlockVersion::Prepared => queue.select(rules, height, &starts)?,
            BlockVersion::Founding => queue.select_pledged(rules, height, &starts)?,
            BlockVersion::Active => Vec::new(),
        };
        let active_records = if version == BlockVersion::Active {
            queue.select_active(rules, height, &starts)?
        } else {
            Vec::new()
        };
        // Registrations precede the transaction list in the body.
        let mut prefix = (version as u16).encode_to_vec();
        let registered_count = prepared.len() + active_records.len();
        VarU64(registered_count as u64).encode(&mut prefix);
        for raw in prepared
            .iter()
            .map(|record| record.raw)
            .chain(active_records)
        {
            prefix.extend_from_slice(raw);
        }
        let limits = order.ordinary_wire_limits()?;
        // A coverage page ends the BlockBody 8 suffix; its supplement
        // follows the body in the package.
        let listed_page = page
            .map(|candidate| self.page_supplement(order, parent, candidate))
            .transpose()?;
        let mut suffix = ordinary_suffix(version).to_vec();
        if let Some((page, _, _)) = &listed_page {
            require(version == BlockVersion::Founding, "coverage page version")?;
            *suffix.last_mut().expect("coverage option") = 1;
            page.encode(&mut suffix);
        }
        let supplement = listed_page.as_ref().map(|(_, raw, _)| raw.as_slice());
        let framed = |listed: &[u8]| -> Result<(Vec<u8>, Vec<u8>, body::PackageSummary)> {
            let mut body = prefix.clone();
            body.extend_from_slice(listed);
            body.extend_from_slice(&suffix);
            let mut package = Vec::new();
            let summary = body::PackageStream::with_supplement(
                &body,
                std::iter::empty(),
                |_| None,
                supplement,
                limits.into(),
                BlockHeader::MIN_ENCODED_LEN,
                None,
            )?
            .write_to(&mut package, None)?;
            Ok((body, package, summary))
        };

        let mut journal = ordinary_journal(order, parent, net, trial)?;
        let mut upgrades = parent.upgrades.clone();
        upgrades.starts(height);
        let header_wire = |journal: &HeightJournal<'_>,
                           upgrades: &upgrade::Book,
                           body: &[u8],
                           summary: &body::PackageSummary| {
            let core = replay::preview_template(
                order,
                journal,
                HeightClose {
                    accepted: &[],
                    gain: 0,
                    model: parent.release.point.model,
                    minimum: parent.ledger.state().minimum,
                    upgrade: upgrades.commitment(active.rules)?,
                    producer,
                },
                replay::TemplateFields {
                    active,
                    time_ms,
                    parameters: rules.terms.hash(),
                    items: None,
                    improving: false,
                    parent_improvements: parent.ledger.improvements(),
                    body,
                    package_bytes: summary.bytes,
                    part_root: summary.root,
                    bond: 0,
                    grant: None,
                },
            )?;
            let mut wire = core.encode_to_vec();
            false.encode(&mut wire);
            0u128.encode(&mut wire);
            Ok::<_, Failure>(wire)
        };
        let registered = if registered_count == 0 {
            Window::opening_limits(rules, terms, parent)?;
            Vec::new()
        } else {
            let mut windows = parent.windows.clone();
            windows.insert(
                height,
                Arc::new(Window::open(
                    order,
                    parent,
                    net,
                    trial,
                    terms,
                    journal.effective_parent(),
                )?),
            );
            // Enrollment uses the draft header's rules and pool. The final
            // state commitment is derived after enrollment, transactions and
            // height closing.
            let (draft_body, _, draft_summary) = framed(&[0])?;
            let draft = HeaderEnvelope::decode_bounded(
                &header_wire(&journal, &upgrades, &draft_body, &draft_summary)?,
                &rules.order,
            )?;
            let draft = draft.fields();
            order.check_ordinary_template(draft, version, None)?;
            let registrations = if version == BlockVersion::Active {
                body::BodyPrefix::read(
                    &draft_body,
                    draft,
                    rules,
                    &starts,
                    &body::BodyBounds {
                        live: limits,
                        landing: None,
                        max_edits: 0,
                        migration: false,
                    },
                    version,
                )?
                .0
                .registrations
            } else {
                prepared
            };
            let (_, registered) = Window::enroll(
                &self.env,
                rules,
                draft,
                &mut windows,
                EnrollmentContext {
                    height,
                    last_transition: order.last_transition(),
                    starts: &starts,
                },
                &registrations,
                &parent.live_registrations,
                &mut journal,
            )?;
            registered.into_iter().map(|record| record.id).collect()
        };

        // Transactions follow registration fees, as in replay.
        let mut carried = if transactions.is_empty() {
            transactions::Carried::empty()
        } else {
            let room = Room::new(parent, &journal, prefix.len() + suffix.len(), 0, &[limits])?;
            let score_budget = next_score_budget(parent)?;
            let mut open_exam = |journal: &mut HeightJournal<'_>| {
                self.env
                    .execute_open(journal, &parent.exams, &mut *self.source.reader()?)
            };
            let mut execute_filing = |journal: &mut HeightJournal<'_>| {
                let mut reads = Vec::new();
                let mut capacity_wait = None;
                let mut filing = replay::ArchivedFiling {
                    archived: &self.inputs,
                    lookback: None,
                    reads: &mut reads,
                    inspection_reads: None,
                    capacity_wait: &mut capacity_wait,
                    filing: filing::Filing {
                        scoring_memory: capacity::MemoryAllowance::sample(
                            self.env.capacity_source.as_ref(),
                        )?,
                        env: &self.env,
                        order,
                        parent,
                        source: &mut *self.source.reader()?,
                        replacement: None,
                        work: 0,
                        budget: score_budget,
                        check_work: 0,
                        claim: None,
                        verdict: None,
                        local_failure: None,
                    },
                };
                filing.execute(journal, &rules.terms)?;
                Ok((filing.filing.work, filing.filing.check_work))
            };
            let branch = ServiceBranch {
                order,
                nodes: &self.nodes,
                lookback: None,
                provisional: None,
            };
            let filings = safety::block::BlockFilings {
                env: &self.env,
                branch: &branch,
                inputs: &self.inputs,
                parent,
                baseline: parent.release.point.model,
                net: (net.network_id(), net.fork_id()),
            };
            let policy = rules.policy_at(parent.ledger.state().base_rate)?;
            let mut execute_safety = |journal: &mut HeightJournal<'_>,
                                      tx: &nacre_ledger::SignedTx<'_>,
                                      earlier: &[&[u8]],
                                      available: u128| {
                filings.dispatch(journal, tx, earlier, policy, available)
            };
            let mut proposals = transactions::ProposalSelection::new(
                replay::ProposalContext {
                    env: &self.env,
                    order,
                    parent,
                    rules,
                    active_rules: active.rules,
                    exams: &parent.exams,
                    windows: &parent.windows,
                    openings: &parent.openings,
                    model: parent.release.point.model,
                },
                &mut upgrades,
                score_budget,
                score_budget,
            );
            let mut execute_proposals =
                |journal: &mut HeightJournal<'_>,
                 work,
                 fee_room,
                 openings: &BTreeMap<Hash, Opened>| {
                    proposals.execute(
                        journal,
                        &mut *self.source.reader()?,
                        work,
                        fee_room,
                        openings,
                    )
                };
            transactions.execute(
                &mut journal,
                net,
                parent.ledger.state().base_rate,
                policy,
                room,
                Some(transactions::OrdinaryActions {
                    env: &self.env,
                    order,
                    score_budget,
                    open_exam: &mut open_exam,
                    execute_filing: &mut execute_filing,
                    execute_safety: &mut execute_safety,
                }),
                Some(&mut execute_proposals),
            )?
        };

        // The page runs on the post-Tx roster, as replay checks it.
        if let Some((page, _, supplement)) = &listed_page {
            safety::roster::check_page(&self.env, &mut journal, page, supplement)?;
        }
        if let Some(start) = replay::exam_closing_start(height, rules)
            && let Some(window) = parent.windows.get(&start)
        {
            let mut openings = parent.openings.clone();
            openings.append(&mut carried.openings);
            replay::close_exam_view(
                window,
                &mut parent.exams.clone(),
                &mut openings,
                &mut journal,
            )?;
        }
        let closing = upgrades.finish(height, [], journal.ledger())?;
        journal.defer_proposal_closing(closing);

        let mut listed = Vec::new();
        carried.encode(&mut listed);
        let (body, package, summary) = framed(&listed)?;
        let header = header_wire(&journal, &upgrades, &body, &summary)?;
        let checked = HeaderEnvelope::decode_bounded(&header, &rules.order)?;
        order.check_ordinary_template(checked.fields(), version, None)?;
        require(checked.fields().fork == net.fork_id(), "domain")?;
        let input = match listed_page {
            Some((page, raw, _)) => BlockInput {
                header,
                body,
                payloads: BTreeMap::from([(page.model, raw)]),
            },
            None => BlockInput {
                header,
                body: package,
                payloads: BTreeMap::new(),
            },
        };
        if !transactions.is_empty() || page.is_some() {
            // Rebuild every effect from the exact published parent with only
            // the survivors, through the same replay that stages the block.
            self.env.check_ordinary_template(
                &ServiceBranch {
                    order,
                    nodes: &self.nodes,
                    lookback: None,
                    provisional: None,
                },
                parent,
                &input,
                &mut *self.source.reader()?,
                &self.inputs,
            )?;
        }
        Ok((input, registered, carried.outcome))
    }
}

/// The released read pin can borrow a leaf cursor that contains staged blocks.
fn preview_order<'a, D>(pin: &ReadPin<'a, D>) -> Result<Cow<'a, BlockHistory>> {
    let order = pin.order;
    let height = pin.snapshot().head.height;
    if order.height() == height {
        return Ok(Cow::Borrowed(order));
    }
    let mut prefix = order.clone();
    prefix.truncate(height)?;
    Ok(Cow::Owned(prefix))
}

fn ordinary_journal<'a, D>(
    order: &BlockHistory,
    parent: &'a Snapshot<D>,
    net: Net,
    trial: Trial,
) -> Result<HeightJournal<'a>> {
    Ok(parent.ledger.begin_height_with_upgrades(
        &parent.rules.terms,
        BlockContext {
            net,
            genesis: order.genesis_id(),
            parent: order.tip_id(),
            pool: order.active().pool,
            kind: BlockKind::Ordinary(attempt(net, trial)),
        },
        None,
        parent.upgrades.retiring(),
    )?)
}

impl<D> ReadPin<'_, D> {
    /// ScoreBudget for an ordinary child of this checked block.
    pub fn next_score_budget(&self) -> Result<u128> {
        next_score_budget(&self.entry.state)
    }
}

fn next_score_budget<D>(parent: &Snapshot<D>) -> Result<u128> {
    let live = parent.capacity.exponents();
    let height = parent
        .release
        .point
        .height
        .checked_add(1)
        .ok_or(crate::ARITHMETIC)?;
    let promised = parent.ledger.ledger().promised_bounty_work(height)?;
    Ok(replay::score_envelope(parent, live, live, promised)?.live)
}

#[cfg(test)]
mod tests {
    use super::super::publication_tests::FixturePath;
    use super::*;

    #[test]
    fn next_score_budget_keeps_the_forward_reserve_after_decay() {
        let _work = crate::work::test_work();
        let dir = FixturePath::new();
        let mut node = dir.open();
        let origin = node.read(Select::Head).unwrap().at();
        let entry = node.nodes.get_mut(&origin.block_id).unwrap();
        let parent = Arc::make_mut(&mut entry.state);
        // The layout in 06's decay example, with capacity at its base.
        parent.parent_delivery.panel = 15_088_062_602_465_024;
        parent.parent_delivery.service = 5_840_009_595_110_594;
        parent.services[0] = parent.parent_delivery.service;
        node.published.tip = Arc::clone(&entry.state);

        let pin = node.read(Select::Head).unwrap();
        assert_eq!(pin.next_score_budget().unwrap(), 36_016_135_873_782_466);
    }
}
