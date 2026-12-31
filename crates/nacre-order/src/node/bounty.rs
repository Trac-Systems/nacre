use super::policy1::bill::{self, Auxiliary, BlockBill, Evaluation};
use super::*;
use nacre_codec::Error;
use nacre_ledger::{
    AcceptedAward, BountyRecord, BountyTag, BountyTerms, BountyTest, HeightJournal,
};
use nacre_scorer::{
    Sequence,
    cost::{WorkCost, WorkItem, packed_bytes},
    rn,
};

pub(super) fn load(env: &Environment, id: Hash) -> Result<Manifest> {
    #[cfg(test)]
    replay::callback_tests::at_read("bounty manifest")?;
    replay_descriptors!("bounty manifest", env.store.read_manifest(id))
        .map_err(|error| env.store_error(error))
}

pub(super) fn price(manifest: &Manifest, items: &[WorkItem]) -> Result<u128> {
    Ok(WorkCost::new(manifest.config())?.cost(items, manifest.stats().encoded_bytes)?)
}

/// Checked terms for one prospective tag on the selected publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BountyTagCheck {
    pub id: Hash,
    pub record: Hash,
    pub landing: u64,
    pub work: u128,
    pub compatible: bool,
    pub eligible: bool,
}

pub(super) const WORST_TEST: [WorkItem; 1] = [WorkItem::Loss { length: 4096 }];

pub(super) fn post_tags(
    env: &Environment,
    order: &BlockHistory,
    upgrades: &upgrade::Book,
    awards: &[AcceptedAward],
    models: &[Manifest],
    journal: &mut HeightJournal<'_>,
) -> Result<()> {
    let mut reserved_by_bounty = BTreeMap::new();
    for (i, award) in awards.iter().enumerate() {
        let Some(id) = award.bounty else { continue };
        let bounty = journal
            .ledger()
            .bounty(id)?
            .ok_or(Failure::Invalid("missing bounty tag target"))?;
        require(
            bounty.accepts_tag(journal.height()),
            "bounty tag capacity or deadline",
        )?;

        check_schedule(upgrades, &bounty.terms, order)?;
        let before = &models[i];
        let after = &models[i + 1];
        let prior =
            match reserved_by_bounty.get(&id) {
                Some(&reserved) => reserved,
                None => bounty.tags.as_slice().iter().try_fold(
                    0u128,
                    |mut total, tag| -> Result<_> {
                        historical_rules(order, tag)?;
                        for id in [tag.before, tag.after] {
                            total = total
                                .checked_add(price(&load(env, id)?, &WORST_TEST)?)
                                .ok_or(Failure::Invalid("bounty reserve overflow"))?;
                        }
                        Ok(total)
                    },
                )?,
            };
        let before_work = price(before, &WORST_TEST)?;
        let after_work = price(after, &WORST_TEST)?;
        let reserved = prior
            .checked_add(before_work)
            .and_then(|total| total.checked_add(after_work))
            .ok_or(Failure::Invalid("bounty reserve overflow"))?;
        require(
            reserved <= bounty.terms.test_cost_units,
            "bounty work ceiling",
        )?;
        journal.post_bounty_tag(
            id,
            BountyTag {
                height: journal.height(),
                position: i as u64,
                commit: award.commit,
                author: award.author,
                before: before.model_hash(),
                after: after.model_hash(),
                rules: order.active().rules,
            },
            reserved,
        )?;
        reserved_by_bounty.insert(id, reserved);
    }
    Ok(())
}

pub(super) fn check_schedule(
    upgrades: &upgrade::Book,
    terms: &BountyTerms,
    order: &BlockHistory,
) -> Result<()> {
    require(
        upgrades.live.values().all(|proposal| {
            proposal.row.activation.is_none_or(|activation| {
                // Staging has already pinned the scorer and formats.
                // The contract keeps its original work ceiling and dates.
                activation > terms.reveal_by
                    || order
                        .rejection_at(activation)
                        .is_some_and(|split| split.proposal == proposal.row.id)
                    || reveal_fits(proposal.successor_order())
            })
        }),
        "incompatible scheduled bounty",
    )
}

pub(super) fn reveal_fits(rules: &OrderParameters) -> bool {
    // The full ordinary envelope plus dispatch and a single space-7 write
    // containing two tag records and both computed gains.
    let signed_bytes = 65_536;
    let value_bytes =
        2 + BountyRecord::MIN_ENCODED_LEN + 2 * (BountyTag::MIN_ENCODED_LEN + i64::MIN_ENCODED_LEN);
    let units = 1000 + 16 * signed_bytes + 1000 + 64 * (32 + value_bytes as u128);
    upgrade::filing_fits(rules, "SignedTxBytes", signed_bytes, units)
}

const SETTLEMENT_SIGNED_BYTES: u128 = 65_536;
pub(super) const SETTLEMENT_FILING_UNITS: u128 = 1000
    + 16 * SETTLEMENT_SIGNED_BYTES
    + 1000
    + 64 * Ledger::MAX_BOUNTY_SETTLEMENT_WRITE_BYTES as u128;

pub(super) fn settlement_fits(origin: &OrderParameters, next: &OrderParameters) -> bool {
    // Preserve every filing bill that fits the origin schedule. The activation
    // block can be subject to both fee limits.
    let units = SETTLEMENT_FILING_UNITS.min(upgrade::filing_units(origin));
    [origin, next]
        .into_iter()
        .all(|rules| upgrade::filing_fits(rules, "SignedTxBytes", SETTLEMENT_SIGNED_BYTES, units))
}

pub(super) struct Checks<'a> {
    pub env: &'a Environment,
    pub order: &'a BlockHistory,
    pub budget: u128,
    pub work: u128,
    pub local: u128,
    pub local_failure: Option<Failure>,
}

/// Heap bytes of the copied jobs, their work items, the manifest pairs and
/// the gains. They stay live from the first manifest read through scoring.
fn live_bytes(test: &BountyTest, tags: usize) -> u128 {
    let jobs = test.0.as_slice();
    let ids = jobs
        .iter()
        .map(|job| job.ids.as_slice().len())
        .sum::<usize>();
    (jobs.len() * (size_of::<Sequence>() + size_of::<WorkItem>())
        + ids * size_of::<u32>()
        + tags * (size_of::<[Manifest; 2]>() + size_of::<i64>())) as u128
}

/// Read a manifest within the replay allowance and keep its resident charge.
pub(super) fn load_live(
    env: &Environment,
    id: Hash,
    memory: &mut Option<capacity::MemoryAllowance>,
) -> Result<Manifest> {
    if let Some(allowance) = memory {
        allowance.check(
            env.store
                .manifest_read_memory(id)
                .map_err(|error| env.store_error(error))?,
        )?;
    }
    let manifest = load(env, id)?;
    if let Some(allowance) = memory {
        *allowance = allowance.reserve(capacity::manifest_memory(&manifest))?;
    }
    Ok(manifest)
}

impl Checks<'_> {
    fn run(
        &mut self,
        bounty: &BountyRecord,
        test: &BountyTest,
        bill: Option<&mut BlockBill>,
        memory: Option<capacity::MemoryAllowance>,
    ) -> Result<Option<Vec<i64>>> {
        // 12 §6: in replay and historical reads, admit the copied jobs, work
        // items, pairs and gains before they are allocated and each manifest
        // before it is read. The serial endpoint peak is checked against what
        // remains before any endpoint is loaded.
        let tags = bounty.tags.as_slice();
        let mut live = memory;
        if let Some(memory) = &mut live {
            *memory = memory.reserve(live_bytes(test, tags.len()))?;
        }
        let jobs = test
            .0
            .as_slice()
            .iter()
            .map(|job| Sequence {
                ids: job.ids.as_slice().to_vec(),
                first: job.first,
            })
            .collect::<Vec<_>>();
        let items = jobs
            .iter()
            .map(|job| WorkItem::Loss {
                length: job.ids.len(),
            })
            .collect::<Vec<_>>();
        let mut manifests = Vec::with_capacity(tags.len());
        let mut work = 0u128;
        let mut local = 0u128;
        for tag in tags {
            let terms = historical_rules(self.order, tag)?;
            let before = load_live(self.env, tag.before, &mut live)?;
            let mut check = |endpoint: &Manifest| -> Result<bool> {
                let config = endpoint.config();
                if jobs
                    .iter()
                    .flat_map(|job| &job.ids)
                    .any(|&id| id as usize >= config.v)
                {
                    return Ok(false);
                }
                work = work
                    .checked_add(price(endpoint, &items)?)
                    .ok_or(Failure::Invalid("bounty work overflow"))?;
                let cost = WorkCost::new(config)?.check_cost(
                    items.iter().copied(),
                    packed_bytes(config)?,
                    terms.value(6, "CheckLoad"),
                )?;
                local = local
                    .checked_add(cost)
                    .ok_or(Failure::Invalid("bounty check work overflow"))?;
                Ok(true)
            };
            if !check(&before)? {
                return Ok(None);
            }
            let after = load_live(self.env, tag.after, &mut live)?;
            if !check(&after)? {
                return Ok(None);
            }
            manifests.push([before, after]);
        }
        if work > bounty.terms.test_cost_units {
            return Ok(None);
        }
        let reserved = bill
            .as_deref()
            .map(|bill| {
                let mut reserved = *bill;
                reserved.charge(Auxiliary::Bounty, Evaluation { work, check: local })?;
                Ok::<_, Failure>(reserved)
            })
            .transpose()?;
        if let Some(memory) = live {
            // Endpoints are opened serially beside the charged manifests,
            // jobs and results reserved above.
            let peak = manifests.iter().flatten().try_fold(0, |peak, manifest| {
                let (endpoint, scratch) = scoring::endpoint_memory(manifest, true)?;
                Ok::<_, Failure>(peak.max(bill::add(endpoint, scratch)?))
            })?;
            memory.check(peak)?;
        }
        if let (Some(bill), Some(reserved)) = (bill, reserved) {
            *bill = reserved;
        } else {
            let work = bill::add(self.work, work)?;
            require(work <= self.budget, "bounty block work")?;
            let local = bill::add(self.local, local)?;
            (self.work, self.local) = (work, local);
        }

        let mut results = Vec::with_capacity(manifests.len());
        for [before, after] in manifests {
            let mean = |manifest: &Manifest| -> Result<Option<i64>> {
                #[cfg(test)]
                replay::callback_tests::at_read("bounty endpoint")?;
                let endpoint = scoring::Endpoint::load_endpoint(
                    &self.env.store,
                    manifest,
                    self.env.recovering,
                )?;
                let mut sum = 0i128;
                for job in &jobs {
                    match endpoint.loss(job) {
                        Ok(loss) => sum += i128::from(loss),
                        Err(nacre_scorer::Error::Domain(_) | nacre_scorer::Error::Overflow(_)) => {
                            return Ok(None);
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
                let rounded = rn(sum, jobs.len() as u128 * 128)?;
                Ok(i64::try_from(rounded).ok())
            };
            let Some(before) = mean(&before)? else {
                return Ok(None);
            };
            let Some(after) = mean(&after)? else {
                return Ok(None);
            };
            let Some(gain) = before.checked_sub(after) else {
                return Ok(None);
            };
            results.push(gain);
        }
        Ok(Some(results))
    }
}

impl Checks<'_> {
    pub fn evaluate(
        &mut self,
        bounty: &BountyRecord,
        test: &BountyTest,
    ) -> std::result::Result<Option<Vec<i64>>, Error> {
        let result = self.run(bounty, test, None, None);
        self.finish(result)
    }

    pub fn evaluate_in_block(
        &mut self,
        bounty: &BountyRecord,
        test: &BountyTest,
        bill: &mut BlockBill,
        memory: capacity::MemoryAllowance,
    ) -> std::result::Result<Option<Vec<i64>>, Error> {
        let result = self.run(bounty, test, Some(bill), Some(memory));
        self.finish(result)
    }

    fn finish(
        &mut self,
        result: Result<Option<Vec<i64>>>,
    ) -> std::result::Result<Option<Vec<i64>>, Error> {
        result.map_err(|error| match self.env.input_error(error) {
            error if error.is_callback_cause() => {
                self.local_failure = Some(error);
                Error::InvalidValue("missing-data")
            }
            Failure::Pending => Error::InvalidValue("missing-data"),
            Failure::Unsupported => Error::InvalidValue("bounty historical scoring rules"),
            _ => Error::InvalidValue("bounty work or score"),
        })
    }
}

fn historical_rules<'a>(order: &'a BlockHistory, tag: &BountyTag) -> Result<&'a OrderParameters> {
    let block = order.block(tag.height).ok_or(Failure::Pending)?;
    require(block.header().rules == tag.rules, "bounty tag rules")?;
    Ok(block.parameters())
}

/// Reproduce gains when both the reveal and removal happened between
/// consecutive settled snapshots. Use the same evaluator as transaction
/// replay, with the original record's work ceiling and replay's memory
/// admission against the capacity available to this read.
pub(super) fn historical_gains(
    env: &Environment,
    order: &BlockHistory,
    record: &BountyRecord,
    test: &BountyTest,
) -> Result<Vec<i64>> {
    require(
        test.valid_lengths() && record.terms.test_commitment == test.hash(),
        "historical bounty test",
    )?;
    let mut checks = Checks {
        env,
        order,
        budget: record.terms.test_cost_units,
        work: 0,
        local: 0,
        local_failure: None,
    };
    let memory = capacity::MemoryAllowance::sample(env.capacity_source.as_ref())?;
    checks
        .run(record, test, None, Some(memory))?
        .ok_or(Failure::Unverified)
}
