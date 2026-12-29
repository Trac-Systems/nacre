//! Validate a regular policy-1 landing against its private model prefix.

use nacre_codec::{Hash, Reader};
use nacre_exam::Draw;
use nacre_rules::{
    capacity::Exponents,
    outcome::{Observation, Schedule},
};

use crate::{
    BlockVersion, ComparisonShape, HeaderEnvelope, OrderParameters,
    node::{
        Environment, Failure, Result, Rules, ScoreSide,
        body::Accepted,
        capacity::MemoryAllowance,
        items::{self, Panel},
        regular::Applied,
        require,
        scoring::{Endpoint, Job},
    },
    outcome_settlement::{Claim, CreditedPrefix},
};

use super::{
    causal::CausalReplay,
    columns::{self, Columns},
    observations,
    proof::RetainedProofs,
    row::{ContextualBody, ItemRow, RowLayout},
    stats,
};

/// Before requesting detached edit payloads, check the exact count and span.
/// Stored ordinals are supplied by the Draw for the later individual reads.
pub(in crate::node) fn check_span(
    body: &ContextualBody<'_>,
    schedule: Option<&Schedule>,
) -> Result<()> {
    let ordinals = [0; nacre_exam::DRAW_ROWS];
    let layout = RowLayout::new(BlockVersion::Active, schedule, &ordinals)?;
    let _rows = body.rows(Some(layout))?;
    Ok(())
}

/// Keep exact authenticated bytes and compact offsets; no decoded panel or
/// per-row hash table survives the scan.
pub(in crate::node) struct ActiveRows {
    header: HeaderEnvelope,
    shape: ComparisonShape,
    draw: Hash,
    seed: Hash,
    schedule: Schedule,
    ordinals: Vec<u32>,
    models: Vec<Hash>,
    columns: Columns,
    raw: Vec<u8>,
    pub observations: Vec<Observation>,
}

impl ActiveRows {
    #[allow(clippy::too_many_arguments, reason = "authenticated landing inputs")]
    pub fn check<D>(
        draw: &Draw<D>,
        jobs: &[Job],
        result: &Applied,
        edits: &[Accepted<'_>],
        raw: &[u8],
        header: &HeaderEnvelope,
        env: &Environment,
        params: &OrderParameters,
        minimum: u128,
        demand: u64,
        memory: MemoryAllowance,
    ) -> Result<Self> {
        let header_fields = header.fields();
        let schedule = draw
            .schedule()
            .ok_or(Failure::Invalid("missing active draw schedule"))?;
        let shape =
            ComparisonShape::regular(BlockVersion::Active, Some(schedule), edits.len() as u64)?;
        require(shape.item_count() == header_fields.item_count, "item count")?;
        require(result.models.len() == edits.len() + 1, "prefix model count")?;
        let stored = columns::stored_selection(draw);
        let layout = columns::RowLayout::regular(draw.hash(), &stored, schedule)?;
        let models: Vec<_> = result
            .models
            .iter()
            .map(|model| model.model_hash())
            .collect();
        let (columns, measured) = stats::scan(
            raw,
            stats::Comparisons {
                layout: &layout,
                schedule: Some(schedule),
                first: 1,
                models: &models,
            },
            header_fields.item_count,
            &header_fields.item_root,
            params,
            |_, _| {},
        )?;
        let mut credited = CreditedPrefix::new(
            draw.hash(),
            models[0],
            result.models[0].stats().parameters,
            minimum,
        );
        for ((edit, model), measurement) in edits.iter().zip(&result.models[1..]).zip(measured) {
            credited.admit(
                measurement,
                Claim {
                    after: edit.after,
                    quality: edit.quality,
                    credit: edit.credit,
                    gain: edit.gain,
                },
                model.stats().parameters,
                params,
            )?;
        }
        let (model, minimum) = credited.finish(demand, header_fields.gain)?;
        require(
            model == result.prefix.manifest().model_hash() && minimum == result.prefix.minimum(),
            "credited model and minimum",
        )?;

        let ordinals: Vec<_> = stored.iter().map(|entry| entry.ordinal).collect();
        let row_layout = RowLayout::new(BlockVersion::Active, Some(schedule), &ordinals)?;
        let observations = observations::verify_panel(
            row_layout,
            draw.seed(),
            env.tokenizer.as_deref(),
            memory,
            raw,
            shape,
            jobs,
        )?;

        memory.check(
            raw.len() as u128 + observations.capacity() as u128 * size_of::<Observation>() as u128,
        )?;
        let mut retained = Vec::new();
        retained
            .try_reserve_exact(raw.len())
            .map_err(|_| Failure::StagingCapacity("active item bytes"))?;
        retained.extend_from_slice(raw);
        Ok(Self {
            header: header.clone(),
            shape,
            draw: draw.hash(),
            seed: draw.seed(),
            schedule: schedule.clone(),
            ordinals,
            models,
            columns,
            raw: retained,
            observations,
        })
    }

    pub fn capacity_bytes(&self) -> u128 {
        self.raw.capacity() as u128
            + self.ordinals.capacity() as u128 * size_of::<u32>() as u128
            + self.models.capacity() as u128 * size_of::<Hash>() as u128
            + self.columns.comparisons.capacity() as u128
                * size_of::<columns::ComparisonColumns>() as u128
            + self.observations.capacity() as u128 * size_of::<Observation>() as u128
            + self.schedule.bands().len() as u128 * size_of::<nacre_rules::outcome::Band>() as u128
    }

    pub fn root(&self) -> Hash {
        self.columns.root
    }

    pub fn schedule(&self) -> &Schedule {
        &self.schedule
    }

    pub fn private_journal(&self) -> Result<(super::journal::Target, super::journal::SampleShape)> {
        let target = super::journal::Target::active(&self.header)?;
        let shape = super::journal::SampleShape::new(
            self.shape,
            Some(&self.schedule),
            nacre_rules::outcome::SampleRate::POLICY_1,
            1,
        )?;
        Ok((target, shape))
    }

    fn layout(&self) -> Result<RowLayout<'_>> {
        Ok(RowLayout::new(
            BlockVersion::Active,
            Some(&self.schedule),
            &self.ordinals,
        )?)
    }

    fn proofs(&self) -> Result<RetainedProofs<'_>> {
        RetainedProofs::new(
            &self.header,
            self.shape,
            self.layout()?,
            self.draw,
            &self.models,
            &self.raw,
        )
    }

    pub fn proof(&self, id: Hash, index: u64) -> Result<Vec<u8>> {
        require(id == self.header.id(), "item proof target")?;
        self.proofs()?.build(index)
    }

    pub fn authenticate(&self, header: &crate::BlockHeader, proof: &[u8]) -> Result<usize> {
        require(
            header.id_for(BlockVersion::Active) == self.header.id(),
            "item proof target",
        )?;
        usize::try_from(self.proofs()?.authenticate(proof)?.index)
            .map_err(|_| Failure::Invalid("item proof index"))
    }

    fn reader(&self, comparison: u64) -> Reader<'_> {
        let range = &self.columns.comparisons[(comparison - 1) as usize];
        Reader::new(&self.raw[range.start as usize..range.end as usize])
    }

    pub fn compare(
        &self,
        row: &ItemRow<'_>,
        jobs: &[Job],
        ends: [&Endpoint; 2],
        first: usize,
        tokenizer: Option<&nacre_text::Tokenizer>,
        memory: MemoryAllowance,
    ) -> Result<bool> {
        if row.kind == 25 && first == 0 {
            return CausalReplay::new(&self.schedule, self.seed, tokenizer, memory)
                .compare(row, ends);
        }
        let mut results = (first..2)
            .map(|side| self.matches_endpoint(row, jobs, ends[side], side, tokenizer, memory));
        let before = results.next().expect("checked side");
        let after = results.next().unwrap_or(Ok(true));
        Ok(!(before? & after?))
    }

    fn matches_endpoint(
        &self,
        row: &ItemRow<'_>,
        jobs: &[Job],
        endpoint: &Endpoint,
        side: usize,
        tokenizer: Option<&nacre_text::Tokenizer>,
        memory: MemoryAllowance,
    ) -> Result<bool> {
        let claimed = row.scores[side];
        if row.kind == 25 {
            let replay = CausalReplay::new(&self.schedule, self.seed, tokenizer, memory);
            return match replay.generate(row.position, row.ordinal, endpoint) {
                Ok(actual) => Ok(
                    actual.value == claimed.value && row.histories[side].tokens().eq(actual.ids)
                ),
                Err(Failure::Score(
                    nacre_scorer::Error::Domain(_) | nacre_scorer::Error::Overflow(_),
                )) => Ok(false),
                Err(error) => Err(error),
            };
        }
        let job = &jobs[row.position as usize];
        let measured = items::objective(job.run_with_history(endpoint, row.kind, tokenizer))?;
        Ok(measured.is_some_and(|(score, ids)| {
            score.value == claimed.value
                && claimed.checks().eq(score.checks.as_slice().iter().copied())
                && row.histories[side].tokens().eq(ids)
        }))
    }

    pub fn pair_work(&self, panel: &Panel, index: usize) -> Result<u128> {
        let (comparison, position) = self.shape.locate(index as u64)?;
        let pair = (comparison - 1) as usize;
        let endpoint = |model: &nacre_store::Manifest| {
            if position < crate::shape::STORED_ROWS {
                return items::cost(
                    model,
                    std::slice::from_ref(&panel.jobs()[position as usize]),
                );
            }
            let bands = self.schedule.bands();
            let band = bands[bands.partition_point(|band| band.first() <= position) - 1];
            let work = nacre_scorer::cost::WorkCost::new(model.config())?;
            work.outcome_job(band.input_ids(), band.factor())?
                .checked_add(work.cold(model.stats().encoded_bytes)?)
                .ok_or(crate::ARITHMETIC.into())
        };
        endpoint(&panel.models[pair])?
            .checked_add(endpoint(&panel.models[pair + 1])?)
            .ok_or(crate::ARITHMETIC.into())
    }

    fn row(&self, comparison: u64, position: u64) -> Result<ItemRow<'_>> {
        let mut reader = self.reader(comparison);
        let layout = self.layout()?;
        for p in 0..position {
            layout.read_row(&mut reader, comparison, p)?;
        }
        Ok(layout.read_row(&mut reader, comparison, position)?)
    }

    pub fn check_endpoint(
        &self,
        panel: &Panel,
        index: usize,
        side: ScoreSide,
        env: &Environment,
    ) -> Result<bool> {
        let (comparison, position) = self.shape.locate(index as u64)?;
        let row = self.row(comparison, position)?;
        let side = usize::from(side == ScoreSide::Child);
        let model = &panel.models[(comparison - 1) as usize + side];
        let memory = MemoryAllowance::sample(env.capacity_source.as_ref())?;
        let (resident, scratch) = super::super::scoring::endpoint_memory(model, true)?;
        let memory = memory.reserve(resident + scratch)?;
        let endpoint = Endpoint::load_endpoint(&env.store, model, env.recovering)?;
        self.matches_endpoint(
            &row,
            panel.jobs(),
            &endpoint,
            side,
            env.tokenizer.as_deref(),
            memory,
        )
    }

    pub fn recheck(
        &self,
        panel: &Panel,
        index: usize,
        store: &nacre_store::Store,
        tokenizer: Option<&nacre_text::Tokenizer>,
        memory: MemoryAllowance,
        recovering: bool,
    ) -> Result<bool> {
        let (comparison, position) = self.shape.locate(index as u64)?;
        let row = self.row(comparison, position)?;
        let pair = (comparison - 1) as usize;
        let models = &panel.models[pair..=pair + 1];
        let memory = memory.reserve(items::dispute_models_memory(models)?)?;
        let ends = panel.endpoints(pair, store, recovering)?;
        self.compare(&row, panel.jobs(), ends.each_ref(), 0, tokenizer, memory)
    }

    pub fn private_check(
        &self,
        panel: &Panel,
        plan: &items::CheckPlan,
        env: &Environment,
        memory: MemoryAllowance,
        mut progress: impl FnMut(bool) -> Result<()>,
    ) -> Result<Option<Vec<u8>>> {
        let all = matches!(plan, items::CheckPlan::All);
        let mut selected = match plan {
            items::CheckPlan::All => [].as_slice().iter().peekable(),
            items::CheckPlan::Sample(indices) => indices.iter().peekable(),
        };
        let layout = self.layout()?;
        use super::panel_memory::ScoreReservation;

        let memory =
            memory.reserve_scoring(ScoreReservation::CheckedRows, self.capacity_bytes())?;
        let mut previous = None;
        for pair in 0..self.shape.comparisons() {
            let first_index = pair * self.schedule.rows();
            let end_index = first_index + self.schedule.rows();
            if !all && selected.peek().is_none_or(|&&index| index >= end_index) {
                continue;
            }
            let comparison = pair + 1;
            let pair = pair as usize;
            let models = &panel.models[pair..=pair + 1];
            let scratch = memory.reserve_scoring(
                ScoreReservation::CheckedBackend,
                items::dispute_models_memory(models)?,
            )?;
            let before = match previous.take() {
                Some(endpoint) => endpoint,
                None => Endpoint::load_endpoint(&env.store, &models[0], env.recovering)?,
            };
            let after = Endpoint::load_endpoint(&env.store, &models[1], env.recovering)?;
            let mut reader = self.reader(comparison);
            let first = usize::from(all && pair != 0);
            for position in 0..self.schedule.rows() {
                let index = first_index + position;
                let row = layout.read_row(&mut reader, comparison, position)?;
                if !all && selected.next_if_eq(&&index).is_none() {
                    continue;
                }
                progress(false)?;
                if self.compare(
                    &row,
                    panel.jobs(),
                    [&before, &after],
                    first,
                    env.tokenizer.as_deref(),
                    scratch,
                )? {
                    return Ok(Some(self.proof(self.header.id(), index)?));
                }
                progress(true)?;
            }
            if all {
                previous = Some(after);
            }
        }
        require(selected.next().is_none(), "unused private check indices")?;
        Ok(None)
    }
}

/// Price only the added outcome work. The stored work was already derived
/// from the actual stored jobs.
pub(in crate::node) fn endpoint_work(
    model: &nacre_store::Manifest,
    jobs: &[Job],
    rules: &Rules,
    schedule: &Schedule,
    effective: Exponents,
) -> Result<u128> {
    let stored = items::cost(model, jobs)?;
    let generated = super::limits::outcome_work(rules, schedule, model.config(), effective)?;
    stored
        .checked_add(generated)
        .ok_or(crate::ARITHMETIC.into())
}
