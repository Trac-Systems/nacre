//! Tiny policy-0 item tables and the mined row-zero dispute pairs.
mod paired;

use std::collections::BTreeMap;

use nacre_codec::{
    Decode, HashContext, List, ListProof, Reader, VarU64, Versioned, h, impl_nbe_struct,
    merkle_root,
};
use serde_json::Value;

use super::{
    Archive, Block, Error, Hash, Header, Record, Result, Stage, Traces, array, digest, number,
    summary_hash,
};

#[derive(Debug, PartialEq)]
struct Score {
    value: u64,
    checks: List<u64, 4>,
}
impl_nbe_struct!(Score {value:u64, checks:List<u64,4>});

#[derive(Debug, PartialEq)]
struct Item {
    comparison: u64,
    position: u16,
    kind: u8,
    ordinal: u32,
    baseline: Score,
    child: Score,
}
impl_nbe_struct!(Item {
    comparison: u64,
    position: u16,
    kind: u8,
    ordinal: u32,
    baseline: Score,
    child: Score
});

fn read_item(archive: Archive, reader: &mut Reader<'_>) -> Result<Item> {
    if archive == Archive::First {
        return Ok(Item {
            comparison: u64::from(u16::decode(reader)?),
            position: u16::decode(reader)?,
            kind: u8::decode(reader)?,
            ordinal: u32::decode(reader)?,
            baseline: Score::decode(reader)?,
            child: Score::decode(reader)?,
        });
    }
    let item = Item::decode(reader)?;
    if item.kind >= 17 {
        for _ in 0..2 {
            let ids = List::<u32, 64>::decode(reader)?;
            if ids.as_slice().is_empty() {
                return Err(Error::invalid("empty generated history"));
            }
        }
    }
    Ok(item)
}

fn item_id(context: &[u8], wire: &[u8]) -> Hash {
    h(HashContext::ExamResult, &[context, wire].concat())
}

fn evidence(archive: Archive, bytes: &[u8]) -> Result<(Hash, Item, &[u8], ListProof)> {
    let mut r = Reader::new(bytes);
    let target = match archive {
        Archive::First => Versioned::<Hash, 1>::decode(&mut r)?.0,
        Archive::Current => Versioned::<Hash, 2>::decode(&mut r)?.0,
    };
    let wire = r.remaining_bytes();
    let item = read_item(archive, &mut r)?;
    let wire = &wire[..wire.len() - r.remaining()];
    let path = ListProof::decode_exact(r.remaining_bytes())?;
    Ok((target, item, wire, path))
}

fn column(record: &Record, draw: Hash, model: Hash) -> Result<Reader<'_>> {
    let mut r = Reader::new(record.wire());
    if Versioned::<Hash, 1>::decode(&mut r)?.0 != draw
        || Hash::decode(&mut r)? != model
        || VarU64::decode(&mut r)?.0 != 1544
    {
        return Err(Error::invalid("incorrect score column"));
    }
    Ok(r)
}

impl Traces {
    pub(super) fn verify_items(
        &self,
        stage: Stage,
        row: &Block,
        before: Hash,
        header: &Header<'_>,
        draw: &Record,
        raw: &[u8],
    ) -> Result<()> {
        let receipts = array(&row.summary["scoring"], "receipts")?;
        let [left, right] = receipts else {
            return Err(Error::invalid("expected two score columns"));
        };
        let scores = |id| self.get(stage, "Scores", &summary_hash(Some(id), "scores")?);
        let mut baseline = column(scores(left)?, draw.id(), before)?;
        let mut child = column(scores(right)?, draw.id(), row.model)?;
        let archive = self.archive();
        let version = if archive == Archive::First { 1 } else { 2 };
        let context = [&[version, 0][..], &draw.id(), &before, &row.model].concat();
        let mut panel = Reader::new(draw.wire());
        Versioned::<Hash, 1>::decode(&mut panel)?;
        Hash::decode(&mut panel)?;
        let mut table = Reader::new(raw);
        if VarU64::decode(&mut panel)?.0 != 1544 || VarU64::decode(&mut table)?.0 != 1544 {
            return Err(Error::invalid("wrong item count"));
        }
        // Each tiny bucket fits in one genesis shard. The draw carries the
        // entry's bytes while the signed result carries its original ordinal.
        let mut shards = BTreeMap::new();
        for shard in self
            .file(Stage::Genesis)
            .records()
            .filter(|r| r.kind() == "Shard")
        {
            let mut r = Reader::new(shard.wire());
            let kind = Versioned::<u8, 2>::decode(&mut r)?.0;
            let entries = List::<[u8; 64], 1024>::decode_exact(r.remaining_bytes())?;
            if shards.insert(kind, entries).is_some() {
                return Err(Error::invalid("duplicate tiny shard"));
            }
        }
        let mut ids = Vec::with_capacity(1544);
        let mut items = Vec::with_capacity(1544);
        for (expected, quota) in paired::QUOTAS.into_iter().enumerate() {
            for i in 0..quota {
                let position = items.len() as u16;
                let wire = table.remaining_bytes();
                let item = read_item(archive, &mut table)?;
                let wire = &wire[..wire.len() - table.remaining()];
                let kind = u8::decode(&mut panel)?;
                let index = u32::decode(&mut panel)?;
                let family = Hash::decode(&mut panel)?;
                let problem = Hash::decode(&mut panel)?;
                let start = u32::decode(&mut panel)?;
                let entry = shards
                    .get(&kind)
                    .and_then(|shard| shard.as_slice().get(item.ordinal as usize));
                if usize::from(kind) != expected
                    || index as usize != i
                    || entry.map(|e| e.as_slice()) != Some([family, problem].concat().as_slice())
                    || item.comparison != 1
                    || item.position != position
                    || item.kind != kind
                    || item.baseline != Score::decode(&mut baseline)?
                    || item.child != Score::decode(&mut child)?
                {
                    return Err(Error::invalid("wrong item position or score"));
                }
                if kind < 7 {
                    let tokens = self.loss_window(kind, family, problem, start)?;
                    for (channels, score) in [
                        (header.improvements - 1, &item.baseline),
                        (header.improvements, &item.child),
                    ] {
                        if score.value != loss(&tokens, channels)
                            || !score.checks.as_slice().is_empty()
                        {
                            return Err(Error::invalid("incorrect tiny loss"));
                        }
                    }
                } else {
                    paired::check_behavior(kind, &item.baseline)?;
                    paired::check_behavior(kind, &item.child)?;
                }
                ids.push(item_id(&context, wire));
                items.push(item);
            }
        }
        if [baseline, child, panel, table]
            .iter()
            .any(|r| r.remaining() != 0)
            || merkle_root(&ids) != header.item_root
        {
            return Err(Error::invalid("wrong item root or trailing bytes"));
        }
        let scoring = &row.summary["scoring"];
        let test = self.get(stage, "PairedTest", &digest(scoring, "paired_test")?)?;
        paired::compare(&items, &scoring["comparison"], test.wire(), header.gain)?;
        let budget = if archive == Archive::First {
            "ScoreBudget"
        } else {
            "ScoreUnit"
        };
        let dispute_work = paired::work(scoring, self.trace_parameter(6, budget)?)?;
        self.verify_examples(stage, row, raw, &context, ids, dispute_work)
    }

    fn verify_examples(
        &self,
        stage: Stage,
        row: &Block,
        raw: &[u8],
        context: &[u8],
        mut ids: Vec<Hash>,
        dispute_work: u128,
    ) -> Result<()> {
        let negative = array(&row.summary, "negative")?;
        if negative.len() != 7 {
            return Err(Error::invalid("missing negative cases"));
        }
        let payload = &row.summary["inputs"]["payloads"][0];
        if negative[0]
            != serde_json::json!({"case":"missing bytes","reason":"missing-data","verdict":"pending","weight":0,"withhold":payload})
            || negative[1]
                != serde_json::json!({"case":"changed input","reason":"payload hash","append":"21","weight":0,"payload":payload})
        {
            return Err(Error::invalid("wrong missing or changed payload example"));
        }
        let current_layout = self.archive() == Archive::Current;
        for (case, (name, reason)) in negative[2..5].iter().zip([
            (
                "wrong view",
                if current_layout {
                    "seed or view"
                } else {
                    "changed-draw"
                },
            ),
            (
                "invalid upper step",
                if current_layout { "delay end" } else { "delay" },
            ),
            ("above median drift", "block time"),
        ]) {
            super::fields(case, &["case", "reason", "block", "weight"], &[])?;
            if case["case"] != name || case["reason"] != reason || case["weight"] != 0 {
                return Err(Error::invalid("wrong negative candidate"));
            }
            let candidate = Header::read(
                self.archive(),
                self.get(stage, "BlockHeader", &digest(case, "block")?)?
                    .wire(),
            )?;
            self.get(stage, "BlockBody", &candidate.body)?;
            if candidate.parent != row.parent || candidate.height != row.height {
                return Err(Error::invalid("incorrect sibling block"));
            }
        }
        let honest = self.get(stage, "ItemDispute", &digest(&negative[6], "proof")?)?;
        let truncated = row.malformed("dispute")?;
        if honest.wire().split_last().map(|(_, rest)| rest) != Some(truncated.as_slice())
            || evidence(self.archive(), &truncated).is_ok()
        {
            return Err(Error::invalid("expected truncated dispute"));
        }
        let body = self.get(stage, "BlockBody", &row.body)?.wire();
        let prefix = &body[..body.len() - raw.len()];
        for (case, expected) in negative[5..].iter().zip([true, false]) {
            super::fields(
                case,
                &[
                    "block", "case", "index", "proof", "reason", "upheld", "verdict", "work",
                ],
                &[],
            )?;
            let upheld = self.verify_dispute(stage, case, prefix, raw, context, &mut ids)?;
            let (reason, verdict) = if upheld {
                ("item-mismatch", "invalid block")
            } else {
                ("item-correct", "rejected dispute")
            };
            if upheld != expected
                || (digest(case, "block")? == row.id) == upheld
                || case["upheld"] != upheld
                || case["case"] != "item dispute"
                || case["reason"] != reason
                || case["verdict"] != verdict
                || number(case, "index")? != 0
                || u128::from(number(case, "work")?) != dispute_work
            {
                return Err(Error::invalid("incorrect dispute verdict"));
            }
        }
        Ok(())
    }

    fn verify_dispute(
        &self,
        stage: Stage,
        case: &Value,
        prefix: &[u8],
        raw: &[u8],
        context: &[u8],
        ids: &mut [Hash],
    ) -> Result<bool> {
        let target = digest(case, "block")?;
        let header = Header::read(
            self.archive(),
            self.get(stage, "BlockHeader", &target)?.wire(),
        )?;
        let body = self.get(stage, "BlockBody", &header.body)?;
        let proof = self.get(stage, "ItemDispute", &digest(case, "proof")?)?;
        let (block, disputed, wire, path) = evidence(self.archive(), proof.wire())?;
        if block != target {
            return Err(Error::invalid("wrong dispute target"));
        }
        let id = item_id(context, wire);
        self.get(stage, "ExamResult", &id)?;
        ids[0] = id;
        if merkle_root(ids) != header.item_root
            || !path.verify(&id, &header.item_root, 0, 1544, 1544)
        {
            return Err(Error::invalid("invalid dispute path"));
        }
        let mut candidate = Reader::new(body.wire());
        let mut honest = Reader::new(raw);
        if candidate.take(prefix.len())? != prefix
            || VarU64::decode(&mut candidate)?.0 != 1544
            || VarU64::decode(&mut honest)?.0 != 1544
            || disputed != read_item(self.archive(), &mut candidate)?
        {
            return Err(Error::invalid("wrong disputed body"));
        }
        // Both targets have the same draw, endpoints and other 1543 rows.
        // Compare with the exact two loss computations above, before rounding.
        let correct = read_item(self.archive(), &mut honest)?;
        if candidate.remaining_bytes() != honest.remaining_bytes()
            || disputed.comparison != 1
            || disputed.position != 0
            || disputed.kind != 0
            || disputed.ordinal != correct.ordinal
            || disputed.baseline != correct.baseline
            || disputed.child.checks != correct.child.checks
        {
            return Err(Error::invalid("wrong dispute context"));
        }
        let delta = disputed.child.value.abs_diff(correct.child.value);
        if delta > 1
            || paired::loss_utility(disputed.child.value)
                != paired::loss_utility(correct.child.value)
        {
            return Err(Error::invalid("wrong tiny dispute delta"));
        }
        Ok(delta != 0)
    }

    fn loss_window(&self, kind: u8, family: Hash, problem: Hash, start: u32) -> Result<Vec<u32>> {
        let mut p = Reader::new(self.get(Stage::Genesis, "Problem", &problem)?.wire());
        if Versioned::<Hash, 2>::decode(&mut p)?.0 != family || VarU64::decode(&mut p)?.0 != 1 {
            return Err(Error::invalid("wrong loss problem"));
        }
        let source = Hash::decode(&mut p)?;
        if u8::decode(&mut p)? != kind {
            return Err(Error::invalid("loss kind"));
        }
        let document = Hash::decode_exact(p.remaining_bytes())?;
        let mut d = Reader::new(self.get(Stage::Genesis, "Document", &document)?.wire());
        if Versioned::<VarU64, 1>::decode(&mut d)?.0.0 != 1
            || Hash::decode(&mut d)? != source
            || Hash::decode(&mut d)? != family
        {
            return Err(Error::invalid("loss document"));
        }
        let tokens = List::<u32, 2055>::decode_exact(d.remaining_bytes())?;
        let length = if kind == 6 { 2048 } else { 160 };
        if tokens.as_slice().len() != length + 7 || start > 7 {
            return Err(Error::invalid("unexpected tiny loss document or start"));
        }
        let end = start as usize + length;
        tokens
            .as_slice()
            .get(end - 129..end)
            .map(<[u32]>::to_vec)
            .ok_or_else(|| Error::invalid("loss window"))
    }
}

// 03's uniform and one-coordinate witnesses (lines 360, 490–498).
// In the independently rebuilt diagonal manifests each enabled coordinate
// predicts its own token. All other predictors retain the uniform logits.
fn loss(tokens: &[u32], channels: u64) -> u64 {
    tokens
        .windows(2)
        .map(|p| {
            if u64::from(p[0]) >= channels {
                51_326_602_525
            } else if p[0] == p[1] {
                34_150_315_928
            } else {
                51_328_087_960
            }
        })
        .sum()
}
