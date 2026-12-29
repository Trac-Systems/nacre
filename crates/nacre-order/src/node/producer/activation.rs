//! Produce a scheduled child from the checked predecessor and staged upgrade.

use super::*;
use nacre_rules::{Transition, capacity::score_envelope};
use policy1::{
    bill::{Auxiliary, BlockBill, Evaluation, PanelWork},
    migration,
    transition::{DecodePath, intersect_wire},
};
use transactions::{Carried, ProposalSelection};

impl<S: CatalogSource, D: Clone> Coordinator<S, D> {
    pub(super) fn assemble_activation(
        &self,
        history: &ServiceBranch<'_, D>,
        parent: &Snapshot<D>,
        producer: Hash,
        time_ms: u64,
        transactions: &TransactionQueue<'_>,
    ) -> Result<(BlockInput, TransactionOutcome)> {
        let env = &self.env;
        let order = history.order;
        let (net, _) = env.domain(order, parent)?;
        let mut source = self.source.reader()?;
        let mut prepared = env
            .prepare_activation(order, parent, net, &mut *source)?
            .ok_or(Failure::Invalid("unscheduled activation"))?;
        let predecessor_version = BlockVersion::for_parameters(&order.active().parameters);
        let (rows, panel, charge) = match prepared.comparison.take() {
            Some(comparison) => {
                let (rows, panel, charge) = measure(env, predecessor_version, comparison)?;
                (rows, Some(panel), charge)
            }
            None => (Rows::default(), None, Default::default()),
        };
        let candidate = prepared
            .successor
            .as_ref()
            .and_then(|next| next.candidate.clone());
        let activation =
            env.resolve_activation(parent, prepared, panel, candidate.as_deref(), charge)?;
        let DecodePath {
            active,
            rules,
            migration,
        } = DecodePath::for_outcome(
            order.active(),
            &parent.rules,
            activation.selected.as_ref(),
            net.fork_id(),
            activation.panel.is_some(),
        );
        let version = BlockVersion::for_parameters(&active.parameters);
        let height = order.height().checked_add(1).ok_or(crate::ARITHMETIC)?;
        let locked = parent.upgrades.due(height);
        let mut journal = parent.ledger.begin_height_with_upgrades(
            &rules.terms,
            BlockContext {
                net,
                genesis: order.genesis_id(),
                parent: order.tip_id(),
                pool: active.pool,
                kind: BlockKind::Activation { migration },
            },
            locked.map(|live| live.row.id),
            parent.upgrades.retiring(),
        )?;
        let mut upgrades = parent.upgrades.clone();
        upgrades.starts(height);
        activation.apply(&mut journal, &mut upgrades, locked, &rules)?;
        let live = parent.capacity.exponents();
        let bounds = replay::ReplayBounds::new(order, parent, true)?;
        let limits = intersect_wire(
            bounds.live_limits,
            rules.order.capacity().wire_limits(live, []),
        );
        let transition = &activation.transition;
        let mut body = (version as u16).encode_to_vec();
        body.push(0); // No registrations.
        let suffix = suffix(version, transition, &rows);

        let carried = if transactions.is_empty() {
            Carried::empty()
        } else {
            let promised = parent.ledger.ledger().promised_bounty_work(height)?;
            let mut envelope = replay::score_envelope(parent, live, live, promised)?;
            let successor = score_envelope(
                rules.order.capacity().score_unit,
                live,
                live,
                parent.parent_delivery.panel,
                parent.service_price(&rules)?,
                promised,
            )?;
            envelope.live = envelope.live.min(successor.live);
            let migration_work = activation.panel.as_ref().map_or_else(
                || Ok(PanelWork::default()),
                |panel| panel.production_bill(activation.charge.positions()?),
            )?;
            let mut bill = BlockBill::new(envelope, PanelWork::default(), migration_work)?;
            if let Some(outcome) = &activation.founding {
                let work = match outcome {
                    upgrade::founding::Outcome::Failed => 0,
                    upgrade::founding::Outcome::MeasuredFailure { work }
                    | upgrade::founding::Outcome::Installed { work, .. } => *work,
                };
                bill.charge(Auxiliary::MigrationTests, Evaluation { work, check: 0 })?;
            }

            // New proposals use the installed catalog and layout, after the
            // previous lock and all unfinished starts have been retired.
            let mut exams = parent.exams.clone();
            replay::retire_openings(
                &parent.windows,
                parent.ledger.ledger(),
                &parent.openings,
                &mut exams,
                height,
            )?;
            exams.archive_views();
            if let Some(selected) = activation.selected {
                exams
                    .activate(height, selected.catalog, &mut *source)
                    .map_err(|error| env.input_error(error.into()))?;
            }
            let mut room = Room::new(parent, &journal, body.len() + suffix.len(), 0, &[limits])?;
            room.count = room.count.min(rules.order.get("BlockTx"));
            room.fee_units = room.fee_units.min(rules.order.value(7, "FeeLimit"));
            let windows = BTreeMap::new();
            let openings = BTreeMap::new();
            let mut proposals = ProposalSelection::new(
                replay::ProposalContext {
                    env,
                    order,
                    parent,
                    rules: &rules,
                    active_rules: active.rules,
                    exams: &exams,
                    windows: &windows,
                    openings: &openings,
                    model: transition.model,
                },
                &mut upgrades,
                envelope.live,
                bill.remaining(),
            );
            let mut execute_proposals =
                |journal: &mut HeightJournal<'_>,
                 work,
                 fee_room,
                 openings: &BTreeMap<Hash, Opened>| {
                    proposals.execute(journal, &mut *source, work, fee_room, openings)
                };
            transactions.execute(
                &mut journal,
                net,
                parent.ledger.state().base_rate,
                rules.policy_at(parent.ledger.state().base_rate)?,
                room,
                None,
                Some(&mut execute_proposals),
            )?
        };
        let closing = upgrades.finish(height, [], journal.ledger())?;
        journal.defer_proposal_closing(closing);

        carried.encode(&mut body);
        body.extend_from_slice(&suffix);
        let summary = body::PackageStream::new(
            &body,
            std::iter::empty(),
            |_| None,
            limits,
            BlockHeader::MIN_ENCODED_LEN,
            None,
        )?
        .write_to(&mut std::io::sink(), None)?;
        let core = replay::preview_template(
            order,
            &journal,
            HeightClose {
                accepted: &[],
                gain: 0,
                model: transition.model,
                minimum: transition.minimum,
                upgrade: upgrades.commitment(active.rules)?,
                producer,
            },
            replay::TemplateFields {
                active: &active,
                time_ms,
                parameters: rules.terms.hash(),
                items: rows.commitments,
                improving: false,
                parent_improvements: parent.ledger.improvements(),
                body: &body,
                package_bytes: summary.bytes,
                part_root: summary.root,
                bond: 0,
                grant: None,
            },
        )?;
        let mut header = core.encode_to_vec();
        false.encode(&mut header);
        0u128.encode(&mut header);
        let input = BlockInput {
            header,
            body,
            payloads: BTreeMap::new(),
        };
        env.check_activation_template(history, parent, &input, &mut *source, &self.inputs)?;
        Ok((input, carried.outcome))
    }
}

fn suffix(version: BlockVersion, transition: &Transition, rows: &Rows) -> Vec<u8> {
    let mut body = Some(transition.hash()).encode_to_vec();
    body.push(0); // No improvement.
    if version == BlockVersion::Founding {
        body.push(0); // No standalone repair.
    }
    VarU64(rows.commitments.map_or(0, |(count, _)| count)).encode(&mut body);
    body.extend_from_slice(&rows.raw);
    if version == BlockVersion::Founding {
        body.push(0); // No coverage page.
    }
    body
}

#[derive(Default)]
struct Rows {
    raw: Vec<u8>,
    commitments: Option<(u64, Hash)>,
}

fn measure<D>(
    env: &Environment,
    version: BlockVersion,
    comparison: upgrade::MigrationComparison<D>,
) -> Result<(Rows, Panel, nacre_store::Charge)> {
    let upgrade::MigrationComparison {
        draw,
        jobs,
        models,
        charge,
        work,
    } = comparison;
    let [before, after] = models.each_ref().map(Manifest::model_hash);
    let [left, right] = models
        .each_ref()
        .map(|model| scoring::score_stored(&draw, &jobs, &env.store, model, env, None));
    let (left, right) = (left?, right?);
    let mut raw = Vec::new();
    let mut ids = Vec::with_capacity(draw.rows());
    let mut panel_ids = Vec::new();
    let items = if draw.is_safety() {
        let (wide, _) = left.safety_pair(&right, &draw, 0, true)?;
        wide.into_iter()
            .map(|row| {
                ids.push(row.result_id(draw.hash(), before, after));
                row.encode(&mut raw);
                body::Item::from_safety(row)
            })
            .collect::<Result<Vec<_>>>()?
    } else {
        let items = items::pair::stored_rows(
            &draw,
            [
                left.rows_for(draw.hash(), before, draw.rows())?,
                right.rows_for(draw.hash(), after, draw.rows())?,
            ],
            0,
        )?;
        let mut wide = nacre_codec::Hasher::new(HashContext::ExamResult);
        for bytes in [&3u16.to_le_bytes()[..], &draw.hash(), &before, &after] {
            wide.update(bytes);
        }
        for item in &items {
            let id = item.digest_models(draw.hash(), before, after);
            panel_ids.push(id);
            if version == BlockVersion::Active {
                let start = raw.len();
                migration::encode_item(item, &mut raw);
                let mut digest = wide.clone();
                digest.update(&raw[start..]);
                ids.push(digest.finalize());
            } else {
                item.encode(&mut raw);
                ids.push(id);
            }
        }
        items
    };
    let count = items.len() as u64;
    let root = nacre_codec::merkle_root(&ids);
    let panel_root = if panel_ids.is_empty() {
        root
    } else {
        nacre_codec::merkle_root(&panel_ids)
    };
    let panel = Panel::migration(
        &draw,
        jobs,
        Vec::from(models),
        items,
        (count, panel_root),
        work,
        env.tokenizer.as_deref(),
    )?;
    Ok((
        Rows {
            raw,
            commitments: Some((count, root)),
        },
        panel,
        charge,
    ))
}
