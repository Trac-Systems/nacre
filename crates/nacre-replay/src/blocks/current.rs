//! Summary and availability commitments of the current wire layout for the
//! disposable histories.

use nacre_codec::{Decode, Reader, VarU64, Versioned, merkle_root};
use nacre_rules::{State, trials::TrialParameters};
use serde_json::{Value, json};

use super::{
    Block, Error, Header, Progress, Record, Result, Stage, Traces, amount, array, digest, fields,
    hex, number, summary_hash, unsigned,
};

pub(super) fn check_fields(row: &Value) -> Result<()> {
    for (name, count) in [("capacity", 4), ("score_denominator", 2)] {
        let values = array(row, name)?;
        if values.len() != count || values.iter().any(|v| super::as_unsigned(v).is_none()) {
            return Err(Error::invalid(format!("invalid {name}")));
        }
    }
    if !row["recovering"].is_boolean() {
        return Err(Error::invalid("invalid recovering flag"));
    }
    let names = [
        "score",
        "data",
        "positions",
        "registrations",
        "destinations",
        "productive_bytes",
        "draw_positions",
    ];
    fields(&row["delivery"], &names, &[])?;
    for name in names {
        amount(&row["delivery"], name)?;
    }
    Ok(())
}

impl Traces {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn verify_current_block(
        &self,
        stage: Stage,
        row: &Block,
        header: &Header<'_>,
        record: &Record,
        body: &Record,
        state: State,
        parent: &mut Progress,
    ) -> Result<()> {
        let data = &row.summary;
        let height = row.height;
        let trials = TrialParameters::default();
        let opening = trials
            .opening(height)
            .map_err(|_| Error::invalid("trial schedule"))?;
        let trial = trials
            .trial_number(opening, parent.reset)
            .map_err(|_| Error::invalid("trial number"))?;
        let undo = json!({
            "chainwork": unsigned(parent.work), "improvements": parent.improvements,
            "last_target": parent.target, "model": hex(&parent.model),
            "parent_state": hex(&parent.state.hash()), "reset": parent.reset,
            "supply": unsigned(parent.state.supply), "epoch_supply": unsigned(parent.state.epoch_supply),
            "tail": u8::from(parent.state.tail), "base_rate": unsigned(parent.state.base_rate),
        });
        if data["trial"]
            != json!({
                "a": opening.start, "b": opening.landing, "c": opening.close,
                "s": opening.draw_input, "f": opening.first_use, "j": trial,
            })
            || data["undo"] != undo
        {
            return Err(Error::invalid("trial or undo mismatch"));
        }
        let status = if row.improved() {
            "accepted"
        } else if height >= trials.blocks {
            "expired-unopened"
        } else {
            "ordinary"
        };
        let improvements = parent.improvements + u64::from(row.improved());
        if data["status"] != status
            || header.improvements != improvements
            || row.improved() != (header.gain > 0)
            || row.improved() != (row.model != parent.model)
        {
            return Err(Error::invalid("incorrect improvement or ordinary model"));
        }

        let charged = self.verify_body(stage, row, header, body, parent.model)?;
        let mut package = body.wire().to_vec();
        for payload in array(&data["inputs"], "payloads")? {
            let id = summary_hash(Some(payload), "payload")?;
            package.extend(self.get(stage, "EditPayload", &id)?.wire());
        }
        let parts = package.chunks(1 << 20).collect::<Vec<_>>();
        if header.package != Some((package.len() as u64, merkle_root(&parts))) {
            return Err(Error::invalid("incorrect availability package"));
        }

        let (target, mode, checked, work) = if row.improved() {
            let target = (parent.target >> trial).max(4295);
            if header.gain < target || number(&data["improvement"], "demand")? != target {
                return Err(Error::invalid("incorrect improvement demand"));
            }
            (target, "full", 1544, number(&data["scoring"], "total")?)
        } else {
            (parent.target, "rowless", 0, 0)
        };
        if header.target != target
            || data["verification"]
                != json!({"bytes":charged + record.wire().len(),"checked":checked,"mode":mode,"work":work})
        {
            return Err(Error::invalid("progress or verification mismatch"));
        }

        self.verify_current_delivery(row, parent.improvements)?;
        let ancestry = self.get(stage, "Ancestry", &digest(&data["proofs"], "ancestry")?)?;
        let mut r = Reader::new(ancestry.wire());
        if Versioned::<super::Hash, 6>::decode(&mut r)?.0 != parent.id
            || VarU64::decode(&mut r)?.0 != 1
            || r.remaining_bytes() != record.wire()
        {
            return Err(Error::invalid("incorrect ancestry"));
        }
        self.verify_money(stage, row, header, &state, &parent.state)?;
        parent.id = row.id;
        parent.state = state;
        parent.model = row.model;
        parent.work = row.chainwork;
        parent.ids.push(row.id);
        parent.improvements = improvements;
        parent.target = target;
        if row.improved() {
            parent.reset = height;
        }
        Ok(())
    }

    fn verify_current_delivery(&self, row: &Block, prior_edits: u64) -> Result<()> {
        let data = &row.summary;
        // These histories are shorter than the first capacity update. Each
        // witness changes three data words and adds two scoring coefficients.
        let delivery = if row.improved() {
            let positions = 293_984;
            json!({
                "score": positions * (4 * prior_edits + 2), "data": 12,
                "positions": 3, "registrations": 1, "destinations": 3,
                "productive_bytes": 12, "draw_positions": positions,
            })
        } else {
            json!({
                "score": 0, "data": 0, "positions": 0, "registrations": 0,
                "destinations": 0, "productive_bytes": 0, "draw_positions": 0,
            })
        };
        let unit = self.trace_parameter(6, "ScoreUnit")?;
        if data["delivery"] != delivery
            || data["capacity"] != json!([0, 0, 0, 0])
            || data["recovering"] != false
            || data["score_denominator"] != json!([unsigned(unit), 0])
        {
            return Err(Error::invalid("incorrect capacity or delivery"));
        }
        Ok(())
    }
}
