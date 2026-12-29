//! Build payment blocks for node replay fixtures.

use super::*;
use nacre_codec::VarU64;
use nacre_ledger::{BlockContext, BlockKind, HeightClose, HeightJournal, ServiceHistory, SignedTx};

pub(super) fn execute_provider_dispute(
    journal: &mut HeightJournal<'_>,
    history: &dyn ServiceHistory,
    scoring: &mut bounty::Checks<'_>,
) -> Result<()> {
    let available = scoring
        .budget
        .checked_sub(scoring.work)
        .ok_or(Failure::Invalid("score budget"))?;
    let (work, checks) = scoring
        .env
        .store
        .with_preserved_read_io(|store| journal.execute_provider_dispute(history, store, available))
        .map_err(|error| scoring.env.input_error(error.into()))??;
    scoring.work += work;
    scoring.local = scoring
        .local
        .checked_add(checks)
        .ok_or(Failure::Invalid("provider dispute check work overflow"))?;
    Ok(())
}

#[cfg(feature = "fixture-replay")]
impl<S: CatalogSource + Clone, D: Clone> Coordinator<S, D> {
    /// Stage an empty payment block using the fixture rules and work verifier.
    pub fn stage_fixture_payment(&mut self, parent: Hash, producer: Hash) -> Result<Hash> {
        self.stage(self.fixture_payment(parent, producer, &[])?)
    }

    /// Build a payment block from signed fixture transactions for replay tests.
    pub fn fixture_payment(
        &self,
        parent: Hash,
        producer: Hash,
        transactions: &[Vec<u8>],
    ) -> Result<BlockInput> {
        payment(self, parent, producer, transactions)
    }
}

pub(super) fn payment<S: CatalogSource + Clone, D: Clone>(
    node: &Coordinator<S, D>,
    parent: Hash,
    producer: Hash,
    transactions: &[Vec<u8>],
) -> Result<BlockInput> {
    payment_with_failed_transition(node, parent, producer, transactions, None)
}

pub(super) fn payment_with_failed_transition<S: CatalogSource + Clone, D: Clone>(
    node: &Coordinator<S, D>,
    parent: Hash,
    producer: Hash,
    transactions: &[Vec<u8>],
    failed: Option<nacre_rules::Transition>,
) -> Result<BlockInput> {
    let branch;
    let order = if let Some(c) = node.cursors.get(&parent) {
        c
    } else {
        branch = node.prefix(parent)?;
        &branch
    };
    let prior = &node.nodes[&parent].state;
    let (domain, activation) = node.env.domain(order, prior)?;
    let activation = failed
        .as_ref()
        .map(nacre_rules::Transition::hash)
        .or(activation);
    let kind = if activation.is_some() {
        BlockKind::Activation { migration: false }
    } else {
        BlockKind::Ordinary(attempt(domain, order.opening()?.0))
    };
    let context = BlockContext {
        net: domain,
        genesis: order.genesis_id(),
        parent,
        pool: order.active().pool,
        kind,
    };
    let terms = &prior.rules.terms;
    let mut j = prior.ledger.begin_height_with_upgrades(
        terms,
        context,
        failed.as_ref().map(|t| t.proposal),
        prior.upgrades.retiring(),
    )?;
    let mut upgrades = prior.upgrades.clone();
    if let Some(failed) = failed {
        assert_eq!(failed.outcome, nacre_rules::TransitionOutcome::Failed);
        upgrades.activate(prior.upgrades.due(j.height()).unwrap(), j.height(), 1);
    }
    upgrades.starts(j.height());
    let mut attempted = upgrade::Attempted::new(&prior.rules.order);
    let mut catalogs = upgrade::Catalogs::new(&prior.rules.order);
    let mut source = node.source.clone();
    let price = prior.parent_delivery;
    let budget = nacre_rules::capacity::score_envelope(
        prior.rules.order.capacity().score_unit,
        prior.capacity.exponents(),
        prior.capacity.exponents(),
        price.panel,
        price.service,
        prior.ledger.ledger().promised_bounty_work(j.height())?,
    )?
    .live;
    let mut bounty = bounty::Checks {
        env: &node.env,
        order,
        budget,
        work: 0,
        local: 0,
        local_failure: None,
    };
    // An active branch frames its ordinary blocks under version 7.
    let version = crate::BlockVersion::for_parameters(&order.active().parameters);
    let mut body = (version as u16).encode_to_vec();
    body.push(0);
    VarU64(transactions.len() as u64).encode(&mut body);
    let history = node.service_branch(order);
    for bytes in transactions {
        body.extend(bytes);
        let tx = SignedTx::read(&mut Reader::new(bytes), terms.authority_policy())?;
        let verified =
            j.include_transaction(&tx.request(domain, prior.ledger.state().base_rate))?;
        match verified.action_tags() {
            [53] => execute_provider_dispute(&mut j, &history, &mut bounty)?,
            [55] => {
                let mut reads = Vec::new();
                let mut capacity_wait = None;
                let mut filing = super::replay::ArchivedFiling {
                    archived: &node.inputs,
                    lookback: None,
                    reads: &mut reads,
                    inspection_reads: None,
                    capacity_wait: &mut capacity_wait,
                    filing: filing::Filing {
                        scoring_memory: capacity::MemoryAllowance::new(Some(u128::MAX)),
                        env: &node.env,
                        order,
                        parent: prior,
                        source: &mut source,
                        replacement: None,
                        work: bounty.work,
                        budget,
                        check_work: bounty.local,
                        claim: None,
                        verdict: None,
                        local_failure: None,
                    },
                };
                filing.execute(&mut j, terms)?;
                bounty.work = filing.filing.work;
                bounty.local = filing.filing.check_work;
            }
            [56] => j.execute_seal()?,
            [57] => node.env.execute_open(&mut j, &prior.exams, &mut source)?,
            [42 | 43] => j.execute_mining_grant()?,
            tags if tags.iter().any(|tag| matches!(tag, 22..=24 | 50)) => {
                for proposal in j.included_proposals() {
                    if upgrades.can_post(proposal, order.active().rules, j.height()) {
                        node.env.prepare_catalog(
                            proposal,
                            &mut source,
                            &mut catalogs,
                            &upgrades,
                            prior.exams.active(),
                            prior.catalog_stage,
                        );
                    }
                }
                let mut scratch = upgrades.clone();
                let mut proposal_failure = None;
                loop {
                    let result = j.resume_actions_with_context(
                        |proposal, action_ledger| {
                            if !scratch.can_post(proposal, order.active().rules, order.height() + 1)
                            {
                                return Ok(Some(false));
                            }
                            if let Some(error) = catalogs.take_definition_io(proposal) {
                                return replay::posting_result(
                                    &node.env,
                                    Err(error.into()),
                                    &mut proposal_failure,
                                )
                                .map(Some);
                            }
                            if catalogs.needs_preparation(proposal) {
                                return Ok(None);
                            }
                            let attempt = (|| {
                                let mut baseline = prior.as_ref().clone();
                                replay::retire_openings(
                                    &prior.windows,
                                    action_ledger,
                                    &prior.openings,
                                    &mut baseline.exams,
                                    order.height().saturating_add(2),
                                )?;
                                node.env.stage_and_post(
                                    order,
                                    &baseline,
                                    action_ledger,
                                    proposal,
                                    &mut source,
                                    &mut attempted,
                                    &catalogs,
                                    &mut scratch,
                                )
                            })();
                            replay::posting_result(&node.env, attempt, &mut proposal_failure)
                                .map(Some)
                        },
                        |record, test| bounty.evaluate(record, test),
                        budget,
                    );
                    if let Some(error) = proposal_failure
                        .take()
                        .or_else(|| bounty.local_failure.take())
                    {
                        return Err(error);
                    }
                    let Some(proposal) = result? else { break };
                    node.env.complete_catalog(
                        &proposal,
                        &mut source,
                        &mut catalogs,
                        &scratch,
                        prior.exams.active(),
                        prior.catalog_stage,
                    )?;
                }
                if tags.contains(&50)
                    && j.receipts().last().unwrap().outcome == nacre_ledger::Outcome::Success
                {
                    upgrades = scratch;
                }
            }
            _ => j.execute_actions()?,
        }
    }
    let closing = upgrades.finish(j.height(), [], j.ledger())?;
    j.defer_proposal_closing(closing);
    #[cfg(test)]
    j.defer_proposal_closing(
        super::coordinator::tests::read::cold_migration_fixture_lock(j.height(), &mut upgrades),
    );
    activation.encode(&mut body);
    // No improvement and no items; BlockBody 8 also has no repair and no
    // coverage page.
    if version == crate::BlockVersion::Founding {
        body.extend([0; 4]);
    } else {
        body.extend([0, 0]);
    }
    let roots = j.transaction_roots();
    let height = j.height();
    let model = prior.release.point.model;
    let close = HeightClose {
        accepted: &[],
        gain: 0,
        model,
        minimum: prior.ledger.state().minimum,
        upgrade: upgrades.commitment(order.active().rules)?,
        producer,
    };
    let header = BlockHeader {
        network: order.network(),
        fork: domain.fork_id(),
        genesis: order.genesis_id(),
        height,
        parent,
        time_ms: order.median_at(0)? + 600_000 * height,
        work: order.next_work()?,
        producer,
        rules: order.active().rules,
        parameters: terms.hash(),
        pool: context.pool,
        guards: order.active().guards,
        model,
        state: j.preview_state(close)?.hash(),
        tx_count: roots.count,
        tx_root: roots.transactions,
        witness_root: roots.witnesses,
        receipt_root: roots.receipts,
        item_count: 0,
        item_root: h(HashContext::MerkleEmpty, &[]),
        gain: 0,
        last_target: order.last_target(),
        improvements: prior.ledger.improvements(),
        body_id: h(HashContext::BlockBody, &body),
        package_bytes: body.len() as u64,
        part_root: nacre_codec::merkle_root(&[&body]),
        bond: 0,
        score_auth: None,
        nonce: 0,
    };
    let key = order.next_work_key()?;
    let header = match version {
        crate::BlockVersion::Prepared => crate::work::mine_for_test(header, &key).encode_to_vec(),
        crate::BlockVersion::Active | crate::BlockVersion::Founding => {
            let mut header = header;
            while let Err(error) = header.verify_work_for(version, &key) {
                require(
                    error == nacre_codec::Error::InvalidValue("block puzzle"),
                    "fixture work",
                )?;
                header.nonce += 1;
            }
            crate::HeaderEnvelope::new(version, header).encode_to_vec()
        }
    };
    Ok(BlockInput {
        header,
        body,
        payloads: BTreeMap::new(),
    })
}
