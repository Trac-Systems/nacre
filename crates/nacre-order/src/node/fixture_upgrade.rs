//! Signed proposal, vote and rejection inputs for the private replay fixture.

use super::*;
use nacre_codec::{BoundedString, SortedSet, VarU64, merkle_root};
use nacre_crypto::{HybridSecretKey, SigningPurpose};
use nacre_exam::Fixture;
use nacre_ledger::{
    AcceptedAward, Account, AuthRule, AuthorityContent, BlockContext, BlockKind, HeightClose,
    LedgerKey, LedgerLeaf, Proof, SigningContext,
};
use nacre_rules::{
    Proposal, ProposalKind, RuleSet, TransitionOutcome, UPGRADE_WINDOW,
    admission::CommitmentCore,
    trials::{RevealCore, hiding_preimage},
};

fn authority_key(secret: &HybridSecretKey) -> AuthRule {
    AuthRule::Single(Box::new(secret.public_key().unwrap()))
}

fn account(secret: &HybridSecretKey) -> Hash {
    h(HashContext::Account, &authority_key(secret).encode_to_vec())
}

fn proof(net: Net, purpose: SigningPurpose, core: &[u8], secret: &HybridSecretKey) -> Proof {
    let context = SigningContext::from_core(net, purpose, purpose.signer_role(), core).unwrap();
    Proof::new(vec![secret.sign(context.message()).unwrap()]).unwrap()
}

fn authority(
    net: Net,
    purpose: SigningPurpose,
    core: &[u8],
    secret: &HybridSecretKey,
) -> AuthorityContent {
    AuthorityContent {
        signer: nacre_ledger::Signer::Master,
        initial: Some(authority_key(secret)),
        proof: proof(net, purpose, core, secret),
    }
}

impl<S: CatalogSource, D: Clone> Coordinator<S, D> {
    /// Fund a private fixture's in-memory published checkpoint for preview
    /// tests. The resulting settlement has no authenticated archive record.
    pub fn fixture_fund_published_accounts(
        &mut self,
        accounts: impl IntoIterator<Item = (Hash, Account)>,
    ) -> Result<()> {
        require(
            matches!(self.genesis.network, nacre_codec::Network::Private(_)),
            "private funding fixture",
        )?;
        let head = &self.published.tip;
        let id = head.release.block_id;
        let mut ledger = head.ledger.ledger().clone();
        let mut settlement = head.ledger.state().clone();
        for (id, account) in accounts {
            require(
                ledger.account(id)?.is_none(),
                "fixture funding account already exists",
            )?;
            settlement.supply = settlement
                .supply
                .checked_add(account.balance)
                .ok_or(crate::ARITHMETIC)?;
            ledger.insert(
                LedgerKey::Account(id),
                LedgerLeaf::Account(Box::new(account)),
            )?;
        }
        settlement.ledger = ledger.root();
        let funded = SettledLedger::from_state(
            head.ledger.height(),
            head.ledger.improvements(),
            settlement,
            ledger,
        )?;
        let entry = self.nodes.get_mut(&id).expect("published fixture entry");
        Arc::make_mut(&mut entry.state).ledger = funded;
        self.published.tip = Arc::clone(&entry.state);
        Ok(())
    }
}

impl<S: CatalogSource + Clone> Coordinator<S, Fixture> {
    /// Attach the pinned tokenizer for checked scored blocks in this fixture.
    pub fn fixture_attach_tokenizer(&mut self, tokenizer: Tokenizer) -> Result<()> {
        require(
            tokenizer.id() == self.genesis.tokenizer,
            "fixture tokenizer",
        )?;
        self.env.tokenizer = Some(Arc::new(tokenizer));
        Ok(())
    }

    /// Seed the published height-one fixture checkpoint as the order unit tests do.
    pub fn fixture_fund_accounts(&mut self, accounts: impl IntoIterator<Item = (Hash, Account)>) {
        assert_eq!(self.published.tip.release.point.height, 1);
        self.fixture_fund_published_accounts(accounts).unwrap();
    }

    /// Sign a rules proposal with the first vote window available after height one.
    pub fn fixture_post_upgrade(
        &mut self,
        producer: Hash,
        secret: &HybridSecretKey,
        predecessor: &RuleSet,
    ) -> Result<Hash> {
        let proposal = self.fixture_upgrade_proposal(
            predecessor,
            "Fixture rules proposal",
            0,
            2 * UPGRADE_WINDOW + 1,
            3 * UPGRADE_WINDOW + 1,
        )?;
        let mut action = vec![50];
        proposal.encode(&mut action);
        let id = self.fixture_post_actions(producer, secret, &[action])?;
        assert_eq!(
            self.nodes[&id].state.upgrades.live[&0].row.id,
            proposal.hash()
        );
        Ok(proposal.hash())
    }
}

impl<S: CatalogSource + Clone, D: Clone> Coordinator<S, D> {
    /// Build and stage the same signed payment input used by the upgrade unit tests.
    pub fn fixture_post_actions(
        &mut self,
        producer: Hash,
        secret: &HybridSecretKey,
        actions: &[Vec<u8>],
    ) -> Result<Hash> {
        let head = self.read(Select::Head)?;
        let parent = &head.entry.state;
        let (net, _) = self.env.domain(head.order, parent)?;
        let sender = account(secret);
        let nonce = head.ledger().ledger().account(sender)?.unwrap().lanes[0];
        let mut core = vec![1, 0];
        net.network_id().encode(&mut core);
        net.fork_id().encode(&mut core);
        sender.encode(&mut core);
        0u16.encode(&mut core);
        nonce.encode(&mut core);
        core.extend([0, 0]);
        parent.ledger.state().base_rate.encode(&mut core);
        0u128.encode(&mut core);
        (500_000 * actions.len() as u64).encode(&mut core);
        (head.at().height + 1).encode(&mut core);
        core.push(0);
        VarU64(actions.len() as u64).encode(&mut core);
        for action in actions {
            core.extend(action);
        }
        core.push(0);

        let mut wire = vec![1, 0];
        wire.extend(&core);
        proof(net, SigningPurpose::Tx, &core, secret).encode(&mut wire);
        wire.push(0);
        let input = self.fixture_payment(head.at().block_id, producer, &[wire])?;
        let id = self.stage(input)?;
        assert_eq!(
            self.nodes[&id].state.receipts[0].outcome,
            nacre_ledger::Outcome::Success
        );
        self.follow([])?;
        Ok(id)
    }

    /// Stage the rules spec and successor used by a signed fixture proposal.
    pub fn fixture_upgrade_proposal(
        &self,
        predecessor: &RuleSet,
        title: &str,
        bit: u8,
        start: u64,
        timeout: u64,
    ) -> Result<Proposal> {
        let successor = RuleSet {
            predecessor: predecessor.hash(),
            spec_hash: h(HashContext::UpgradeSpec, title.as_bytes()),
            ..predecessor.clone()
        };
        let mut roots = vec![
            successor.hash(),
            successor.spec_hash,
            successor.formats,
            successor.parameters,
            successor.tokenizer,
            successor.scorer,
            successor.pool,
            successor.guards,
            successor.reward_table,
        ];
        roots.sort_unstable();
        roots.dedup();
        self.stage_upgrade_object(41, successor.hash(), &successor.encode_to_vec())?;
        self.stage_upgrade_object(43, successor.spec_hash, title.as_bytes())?;
        Ok(Proposal {
            kind: ProposalKind::Rules,
            title: BoundedString::new(title.into())?,
            spec: successor.spec_hash,
            base: predecessor.hash(),
            successor: successor.hash(),
            artifact: None,
            roots: SortedSet::new(roots)?,
            bit,
            start,
            timeout,
            activation_delay: 1,
        })
    }

    /// Run the consensus voting clock at a simulated height of a private
    /// API fixture. Logical window heights are independent of the short chain
    /// used for the API's branch pins. The state adjustment is in-memory.
    pub fn fixture_signal_clock(&mut self, height: u64, votes: &[(u32, u64)]) -> Result<()> {
        require(
            matches!(self.genesis.network, nacre_codec::Network::Private(_)),
            "private signal fixture",
        )?;
        let head = &self.published.tip;
        let id = head.release.block_id;
        let mut upgrades = head.upgrades.clone();
        upgrades.starts(height);
        upgrades.finish(height, votes.iter().copied(), head.ledger.ledger())?;
        let entry = self.nodes.get_mut(&id).expect("published fixture entry");
        Arc::make_mut(&mut entry.state).upgrades = upgrades;
        self.published.tip = Arc::clone(&entry.state);
        Ok(())
    }

    /// Stage and verify ordinary inputs between signed governance events.
    pub fn fixture_advance(&mut self, height: u64, payout: Hash) -> Result<()> {
        let head = self.read(Select::Head)?.at();
        let mut id = head.block_id;
        for child in head.height + 1..=height {
            let input = self.fixture_clock_block(id, payout)?;
            // Clock blocks are journaled like other staged blocks (12 §2).
            id = self.stage(input)?;
            if child.is_multiple_of(UPGRADE_WINDOW) {
                eprintln!("checked fixture clock through height {child}");
            }
        }
        self.follow([])?;
        Ok(())
    }

    fn fixture_clock_block(&self, parent: Hash, producer: Hash) -> Result<BlockInput> {
        let order = &self.cursors[&parent];
        let prior = &self.nodes[&parent].state;
        let (net, rejection) = self.env.domain(order, prior)?;
        let height = order.height() + 1;
        require(
            rejection.is_none() && prior.upgrades.due(height).is_none(),
            "scheduled transition in fixture clock",
        )?;
        let trial = attempt(net, order.opening()?.0);
        let mut journal = prior.ledger.begin_height_with_upgrades(
            &prior.rules.terms,
            BlockContext {
                net,
                genesis: order.genesis_id(),
                parent,
                pool: order.active().pool,
                kind: BlockKind::Ordinary(trial),
            },
            None,
            prior.upgrades.retiring(),
        )?;
        let mut upgrades = prior.upgrades.clone();
        upgrades.starts(height);
        let closing = upgrades.finish(height, [], journal.ledger())?;
        journal.defer_proposal_closing(closing);
        let body = vec![6, 0, 0, 0, 0, 0, 0];
        let core = replay::preview_template(
            order,
            &journal,
            HeightClose {
                accepted: &[],
                gain: 0,
                model: prior.release.point.model,
                minimum: prior.ledger.state().minimum,
                upgrade: upgrades.commitment(order.active().rules)?,
                producer,
            },
            replay::TemplateFields {
                active: order.active(),
                time_ms: order.median_at(0)? + 600_000 * height,
                parameters: prior.rules.terms.hash(),
                items: None,
                improving: false,
                parent_improvements: prior.ledger.improvements(),
                body: &body,
                package_bytes: body.len() as u64,
                part_root: merkle_root(&[&body]),
                bond: 0,
                grant: None,
            },
        )?;
        let mut header = core.encode_to_vec();
        false.encode(&mut header);
        0u128.encode(&mut header);
        let mut input = BlockInput {
            header,
            body,
            payloads: BTreeMap::new(),
        };
        if core.work > 1 {
            Self::fixture_mine(&mut input, &order.next_work_key()?)?;
        }
        // At work one the test can submit nonce zero directly. Stage always
        // checks the actual proof of work and all other block commitments.
        Ok(input)
    }

    fn fixture_mine(input: &mut BlockInput, key: &Hash) -> Result<()> {
        let header = BlockHeader::decode_exact(&input.header)?;
        input.header = crate::work::mine_for_test(header, key).encode_to_vec();
        Ok(())
    }
}

impl<S: CatalogSource + Clone> Coordinator<S, Fixture> {
    /// Append a checked improvement with a signed yes vote for proposal bit zero.
    pub fn fixture_vote_upgrade(
        &mut self,
        producer: Hash,
        secret: &HybridSecretKey,
        edit: &nacre_edit::EditPayload,
    ) -> Result<Hash> {
        let head = self.read(Select::Head)?;
        let parent = &head.entry.state;
        let order = head.order;
        let (trial, start) = order.opening()?;
        let net = Net::new(start.context.net.0, start.context.net.1).unwrap();
        let author = account(secret);
        let limits = Window::opening_limits(&parent.rules, start, parent)?;
        let payload = edit.encode(&limits)?;
        let digest = h(HashContext::EditPayload, &payload);
        let declaration = edit.declaration(head.at().height, &limits)?;
        let declared = declaration.encode(&limits)?;
        let salt = [19; 32];
        let (fee, bits) = parent.rules.registrations.terms(
            start.context,
            declaration.uses.len() as u128,
            !declaration.changes.is_empty(),
        )?;
        assert_eq!(fee, 0);
        let mut core = CommitmentCore {
            context: start.context,
            rules: order.active().rules,
            pool: order.active().pool,
            author,
            payer: author,
            hidden: h(
                HashContext::CommitHide,
                &hiding_preimage(start.context, author, salt, digest),
            ),
            bounty: None,
            expected: None,
            declaration: &declared,
            fee,
            stamp: 0,
        };
        let mut signed = loop {
            let wire = core.wire();
            if nacre_rules::admission::stamp_passes(&wire, bits) {
                break wire;
            }
            core.stamp += 1;
        };
        let commit_authority = authority(net, SigningPurpose::CommitSign, &signed, secret);
        let commit_core = signed.clone();
        let caps = parent.rules.terms.authority_policy();
        signed.extend(commit_authority.to_nbe(caps.caps)?);
        signed.push(0);
        let (mut input, _, key, selected) = self.prepare_registration_block_with_budget(
            head.snapshot(),
            producer,
            order.median_at(0)? + 600_000 * start.heights.start,
            [signed.as_slice()],
            1,
            signed.len(),
        )?;
        let commit = h(HashContext::Commit, &signed);
        assert_eq!(selected, [commit]);
        Self::fixture_mine(&mut input, &key)?;
        self.stage(input)?;
        self.follow([])?;
        self.fixture_advance(trial.heights.b - 1, producer)?;

        let head = self.read(Select::Head)?;
        let order = head.order;
        let parent = &head.entry.state;
        let draw_input = order.draw_input()?;
        let (delay, seed) = crate::DelayProof::generate(&draw_input, &parent.rules.order)?;
        let view = parent.trial_exams[&trial.heights.a]
            .view(exam_trial(trial))
            .unwrap();
        let draw = view.draw(seed.hash())?;
        let trial_proof = crate::TrialProof {
            anchor: trial.anchor,
            start: trial.heights.a,
            trial: trial.heights.j,
            draw_height: trial.heights.s,
            draw_block: draw_input.block_id,
            seed: seed.hash(),
            delay,
        };
        let mut opening = RevealCore {
            context: start.context,
            commit,
            author,
            draw: draw.hash(),
            salt,
            payload: digest,
            length: payload.len() as u64,
            signals: 0,
        };
        let mut abstention = opening.wire();
        abstention.extend(
            authority(net, SigningPurpose::RevealSign, &abstention, secret).to_nbe(caps.caps)?,
        );
        let (mut input, _, key) = self
            .prepare_scored_block(
                head.snapshot(),
                producer,
                order.median_at(0)? + 600_000 * trial.heights.b,
                &trial_proof,
                &[abstention.as_slice()],
                &BTreeMap::from([(digest, payload)]),
            )?
            .ok_or(Failure::Invalid("fixture vote scored gain"))?;
        let mut header = BlockHeader::decode_exact(&input.header)?;

        // The untagged producer builds the checked comparison and rows. As
        // in the upgrade unit tests, sign the vote and preview the real
        // settlement with that vote before staging the final input.
        let offset = input
            .body
            .windows(abstention.len())
            .position(|wire| wire == abstention)
            .expect("fixture opening in the comparison");
        opening.signals = 1;
        let core = opening.wire();
        let reveal_authority = authority(net, SigningPurpose::RevealSign, &core, secret);
        let mut signed_vote = core.clone();
        signed_vote.extend(reveal_authority.to_nbe(caps.caps)?);
        input
            .body
            .splice(offset..offset + abstention.len(), signed_vote);

        let window = &parent.windows[&trial.heights.a];
        let verified = nacre_ledger::verify_commitment(
            &window.snapshot,
            window.attempt,
            &commit_core,
            &commit_authority,
            None,
            caps,
        )?;
        let mut journal = parent.ledger.begin_staggered_height_with_upgrades(
            &parent.rules.terms,
            BlockContext {
                net,
                genesis: order.genesis_id(),
                parent: head.at().block_id,
                pool: order.active().pool,
                kind: BlockKind::Improvement {
                    attempt: window.attempt,
                    start_root: window.snapshot.root(),
                },
            },
            Some(attempt(net, order.opening()?.0)),
            None,
            parent.upgrades.retiring(),
        )?;
        journal.verify_enrolled_opening(&verified, &core, &reveal_authority)?;
        if let Some(window) = replay::exam_closing_start(header.height, &parent.rules)
            .and_then(|start| parent.windows.get(&start))
        {
            replay::close_exam_view(
                window,
                &mut parent.exams.clone(),
                &mut parent.openings.clone(),
                &mut journal,
            )?;
        }
        let mut upgrades = parent.upgrades.clone();
        upgrades.starts(header.height);
        let closing = upgrades.finish(
            header.height,
            [(opening.signals, header.gain)],
            journal.ledger(),
        )?;
        journal.defer_proposal_closing(closing);
        let awards = [AcceptedAward {
            commit,
            author,
            gain: header.gain,
            bounty: None,
        }];
        header.state = journal
            .preview_state(HeightClose {
                accepted: &awards,
                gain: header.gain,
                model: header.model,
                minimum: parent.ledger.state().minimum,
                upgrade: upgrades.commitment(header.rules)?,
                producer,
            })?
            .hash();
        Self::fixture_package(&mut input, &mut header);
        drop(journal);
        Self::fixture_mine(&mut input, &key)?;
        let id = self.stage(input)?;
        self.follow([])?;
        let vote = &self.nodes[&id].state.upgrades.live[&0].row;
        assert!(vote.yes > 0);
        assert_eq!(vote.yes, vote.total);
        Ok(id)
    }
}

impl<S: CatalogSource + Clone, D: Clone> Coordinator<S, D> {
    /// Evaluate readiness at a private fixture's logical governance height.
    #[cfg(feature = "fixture-replay")]
    pub fn fixture_upgrade_status_at(&self, height: u64) -> Result<Option<UpgradeStatus>> {
        self.upgrade_status_at(height)
    }

    /// Compress the wait after a simulated vote for a private API fixture.
    /// A checked child pays the real ledger refund before the next activation.
    #[cfg(feature = "fixture-replay")]
    pub fn fixture_compact_upgrade_delay(&mut self, proposal: Hash) -> Result<()> {
        require(
            matches!(self.genesis.network, nacre_codec::Network::Private(_)),
            "private upgrade fixture",
        )?;
        let head = &self.published.tip;
        let id = head.release.block_id;
        let lock = head
            .release
            .point
            .height
            .checked_add(1)
            .ok_or(crate::ARITHMETIC)?;
        let mut upgrades = head.upgrades.clone();
        let live = upgrades
            .live
            .values_mut()
            .find(|live| live.row.id == proposal)
            .ok_or(Failure::NotFound)?;
        require(
            live.row.status == nacre_rules::ProposalStatus::LockedIn && live.row.refunded,
            "fixture locked refundable proposal",
        )?;
        live.row.lock = Some(lock);
        live.row.activation = Some(lock.checked_add(1).ok_or(crate::ARITHMETIC)?);
        let mut ledger = head.ledger.ledger().clone();
        ledger.fixture_schedule_proposal_refund(proposal, lock)?;
        let mut state = head.ledger.state().clone();
        state.ledger = ledger.root();
        let settled = SettledLedger::from_state(
            head.ledger.height(),
            head.ledger.improvements(),
            state,
            ledger,
        )?;
        let entry = self.nodes.get_mut(&id).expect("published fixture entry");
        let snapshot = Arc::make_mut(&mut entry.state);
        snapshot.upgrades = upgrades;
        snapshot.ledger = settled;
        self.published.tip = Arc::clone(&entry.state);
        Ok(())
    }

    /// Install a checked split choice at the already built common prefix.
    /// This disposable fixture continues in memory after changing the choice.
    pub fn fixture_select_rejection(&mut self, split: crate::Rejection) -> Result<()> {
        let order = &self.published_order;
        require(
            order.tip_id() == split.parent && order.height() + 1 == split.activation,
            "fixture split predecessor",
        )?;
        let parent = &self.published.tip;
        require(
            parent
                .upgrades
                .due(split.activation)
                .is_some_and(|live| live.row.id == split.proposal),
            "fixture split schedule",
        )?;
        let configured = BlockHistory::new(&self.genesis, &self.env.rules.order)?
            .with_rejections(vec![split])?;
        self.split_id = configured.split_id();
        self.published_order.splits = Arc::clone(&configured.splits);
        for cursor in self.cursors.values_mut() {
            cursor.splits = Arc::clone(&configured.splits);
        }
        Ok(())
    }

    /// Use the real activation preparation and close the rejected proposal.
    pub fn fixture_activate_rejection(&mut self, producer: Hash) -> Result<Hash> {
        let head = self.read(Select::Head)?;
        let order = head.order;
        let parent = &head.entry.state;
        let (net, rejection) = self.env.domain(order, parent)?;
        let height = head.at().height + 1;
        let live = parent
            .upgrades
            .due(height)
            .expect("scheduled fixture activation");
        let prepared = self
            .env
            .prepare_activation(order, parent, net, &mut self.source.clone())?
            .unwrap();
        assert_eq!(prepared.prior.outcome, TransitionOutcome::Rejected);
        assert_eq!(rejection, Some(prepared.prior.hash()));

        let journal = parent.ledger.begin_staggered_height_with_upgrades(
            &parent.rules.terms,
            BlockContext {
                net,
                genesis: order.genesis_id(),
                parent: head.at().block_id,
                pool: order.active().pool,
                kind: BlockKind::Activation { migration: false },
            },
            None,
            Some(live.row.id),
            parent.upgrades.retiring(),
        )?;
        let mut upgrades = parent.upgrades.clone();
        upgrades.starts(height);
        upgrades.activate(live, height, 3);
        let mut input = self.fixture_payment(head.at().block_id, producer, &[])?;
        let mut header = BlockHeader::decode_exact(&input.header)?;
        header.state = journal
            .preview_state(HeightClose {
                accepted: &[],
                gain: 0,
                model: prepared.prior.model,
                minimum: prepared.prior.minimum,
                upgrade: upgrades.commitment(header.rules)?,
                producer,
            })?
            .hash();
        input.header = header.encode_to_vec();
        drop(journal);
        Self::fixture_mine(&mut input, &order.next_work_key()?)?;
        let id = self.stage(input)?;
        self.follow([])?;
        Ok(id)
    }

    fn fixture_package(input: &mut BlockInput, header: &mut BlockHeader) {
        header.body_id = h(HashContext::BlockBody, &input.body);
        let package = [
            input.body.as_slice(),
            input.payloads.values().next().unwrap().as_slice(),
        ]
        .concat();
        header.package_bytes = package.len() as u64;
        header.part_root = merkle_root(&[package]);
        input.header = header.encode_to_vec();
    }
}
