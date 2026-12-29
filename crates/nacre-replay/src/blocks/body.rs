//! Consecutive body fields and the commitment and opening preimages.
use nacre_codec::{Decode, HashContext, ListProof, Reader, VarU64, Versioned, h};
use serde_json::json;

use super::{
    Archive, Block, Error, Hash, Header, Record, Result, Stage, Traces, array, digest, fields,
    number, summary_hash,
};

fn embedded(reader: &mut Reader<'_>, record: &Record) -> Result<()> {
    if reader.take(record.wire().len())? != record.wire() {
        return Err(Error::invalid(format!(
            "incorrect embedded {}",
            record.kind()
        )));
    }
    Ok(())
}

impl Traces {
    pub(super) fn verify_body(
        &self,
        stage: Stage,
        row: &Block,
        header: &Header<'_>,
        body: &Record,
        before: Hash,
    ) -> Result<usize> {
        let data = &row.summary;
        let inputs = &data["inputs"];
        let regs = array(inputs, "registrations")?;
        let payloads = array(inputs, "payloads")?;
        let mut r = Reader::new(body.wire());
        let current_layout = self.archive() == Archive::Current;
        let count = if current_layout {
            Versioned::<VarU64, 6>::decode(&mut r)?.0.0
        } else {
            Versioned::<VarU64, 2>::decode(&mut r)?.0.0
        };
        let start = if current_layout {
            row.height.saturating_sub(17).max(1)
        } else {
            number(&data["trial"], "a")?
        };
        let expected = if current_layout {
            match row.height {
                1 | 19 => 2,
                2 | 20 => 1,
                _ => 0,
            }
        } else {
            match row.height - start {
                0 => 2,
                1 => 1,
                _ => 0,
            }
        };
        if regs.len() != expected
            || count != expected as u64
            || !array(inputs, "transactions")?.is_empty()
            || payloads.len() != usize::from(row.improved())
        {
            return Err(Error::invalid("unexpected block inputs"));
        }
        let mut previous = None;
        for id in regs {
            let record = self.get(
                stage,
                "Commitment",
                &summary_hash(Some(id), "registration")?,
            )?;
            embedded(&mut r, record)?;
            let core = self.signed_content(stage, record, "CommitmentCore")?;
            let stamp = h(HashContext::CommitStamp, core.wire());
            if !matches!(stamp, [0, 0..=127, ..])
                || self.get(stage, "StampInput", &stamp)?.wire() != core.wire()
            {
                return Err(Error::invalid("invalid tiny registration stamp"));
            }
            if previous.is_some_and(|wire| wire >= record.wire()) {
                return Err(Error::invalid("registration order"));
            }
            previous = Some(record.wire());
        }
        if VarU64::decode(&mut r)?.0 != 0
            || Option::<Hash>::decode(&mut r)?.is_some()
            || bool::decode(&mut r)? != row.improved()
        {
            return Err(Error::invalid(
                "unexpected transaction, transition or improvement",
            ));
        }
        if !row.improved() {
            if VarU64::decode_exact(r.remaining_bytes())?.0 != 0 {
                return Err(Error::invalid("ordinary block with items"));
            }
            return Ok(body.wire().len());
        }
        let imp = &data["improvement"];
        let (s, trial) = if current_layout {
            (
                start + 4,
                number(&data["undo"], "reset").map(|reset| (start - 1 - reset) / 18)?,
            )
        } else {
            (number(&data["trial"], "s")?, number(&data["trial"], "j")?)
        };
        let anchor = self.release_at(stage, start - 1)?.block_id;
        let draw_block = self.block(stage, s)?.id;
        let seed = digest(imp, "seed")?;
        let view = digest(imp, "view")?;
        let draw = self.get(stage, "Draw", &digest(imp, "draw")?)?;
        if Hash::decode(&mut r)? != anchor
            || digest(imp, "anchor")? != anchor
            || u64::decode(&mut r)? != start
            || u64::decode(&mut r)? != trial
            || u64::decode(&mut r)? != s
            || Hash::decode(&mut r)? != draw_block
            || digest(imp, "draw_block")? != draw_block
            || Hash::decode(&mut r)? != seed
            || Hash::decode(&mut r)? != view
            || Hash::decode(&mut r)? != draw.id()
        {
            return Err(Error::invalid("incorrect training anchor or draw"));
        }
        let mut panel = Reader::new(draw.wire());
        if Versioned::<Hash, 1>::decode(&mut panel)?.0 != seed
            || Hash::decode(&mut panel)? != view
            || self.get(stage, "View", &view)?.wire() != [&[1, 0][..], &header.pool, &[0]].concat()
        {
            return Err(Error::invalid("wrong exam view"));
        }
        embedded(
            &mut r,
            self.get(stage, "DelayProof", &digest(imp, "delay")?)?,
        )?;
        let root = Hash::decode(&mut r)?;
        let proof = self.get(
            stage,
            "ListProof",
            &digest(&data["proofs"], "registration")?,
        )?;
        let admitted = array(imp, "admitted")?;
        if admitted.len() != 1
            || root != digest(imp, "registration_root")?
            || VarU64::decode(&mut r)?.0 != 1
        {
            return Err(Error::invalid("wrong registration root or edit count"));
        }
        let commit = summary_hash(admitted.first(), "admitted")?;
        if !ListProof::decode_exact(proof.wire())?.verify(&commit, &root, 0, 1, 1)
            || !array(
                &self.block(stage, start)?.summary["inputs"],
                "registrations",
            )?
            .contains(&admitted[0])
        {
            return Err(Error::invalid("registration path"));
        }
        let malformed = row.malformed("body")?;
        let path = row.malformed("list_proof")?;
        let mut malformed_reader = Reader::new(&malformed);
        let malformed_count = if current_layout {
            Versioned::<VarU64, 6>::decode(&mut malformed_reader).map(|v| v.0)
        } else {
            Versioned::<VarU64, 2>::decode(&mut malformed_reader).map(|v| v.0)
        };
        if !matches!(malformed_count, Err(nacre_codec::Error::NonMinimalVarint))
            || proof.wire().strip_prefix(&[1, 0]) != Some(path.as_slice())
            || ListProof::decode_exact(&path).is_ok()
        {
            return Err(Error::invalid(
                "expected nonminimal body and versionless list proof",
            ));
        }
        let accepted = self.get(stage, "Accepted", &digest(imp, "accepted")?)?;
        embedded(&mut r, accepted)?;
        let reveal = self.get(
            stage,
            "Reveal",
            &summary_hash(accepted.inputs().get("opening"), "opening")?,
        )?;
        let mut a = Reader::new(accepted.wire());
        embedded(&mut a, reveal)?;
        if u64::try_from(i64::decode(&mut a)?).ok() != Some(header.gain)
            || u64::decode(&mut a)? != 0
            || u64::decode(&mut a)? != header.gain
            || Hash::decode_exact(a.remaining_bytes())? != row.model
        {
            return Err(Error::invalid("wrong accepted edit"));
        }
        let payload = self.get(
            stage,
            "EditPayload",
            &summary_hash(payloads.first(), "payload")?,
        )?;
        let attempt = Attempt {
            net: header.net,
            anchor,
            start,
            trial,
        };
        self.verify_ranking(stage, row, &attempt, seed, commit)?;
        self.signed_content(stage, reveal, "RevealCore")?;
        self.verify_opening(stage, header, attempt, commit, reveal, payload, draw.id())?;
        self.verify_items(stage, row, before, header, draw, r.remaining_bytes())?;
        Ok(body.wire().len() + payload.wire().len())
    }

    fn signed_content(&self, stage: Stage, signed: &Record, kind: &str) -> Result<&Record> {
        let core = self.get(
            stage,
            kind,
            &summary_hash(signed.inputs().get("core"), "core")?,
        )?;
        let auth = self.get(
            stage,
            "Authority",
            &summary_hash(signed.inputs().get("authorization"), "authorization")?,
        )?;
        let mut r = Reader::new(signed.wire());
        embedded(&mut r, core)?;
        embedded(&mut r, auth)?;
        if (kind == "CommitmentCore" && bool::decode(&mut r)?) || r.remaining() != 0 {
            return Err(Error::invalid("unexpected sponsor or trailing bytes"));
        }
        Ok(core)
    }

    fn verify_ranking(
        &self,
        stage: Stage,
        row: &Block,
        attempt: &Attempt,
        seed: Hash,
        admitted: Hash,
    ) -> Result<()> {
        let first = array(
            &self.block(stage, attempt.start)?.summary["inputs"],
            "registrations",
        )?;
        let duplicate =
            &self.block(stage, attempt.start + 1)?.summary["inputs"]["registrations"][0];
        let imp = &row.summary["improvement"];
        let ordered = array(imp, "ordered")?;
        let current_layout = self.archive() == Archive::Current;
        let ignored = if current_layout {
            "live turn"
        } else {
            "duplicate-core"
        };
        if ordered.len() != 2
            || !first.contains(duplicate)
            || imp["ignored"] != json!([{"id":duplicate,"height":attempt.start+1,"reason":ignored}])
            || digest(&ordered[0], "id")? != admitted
        {
            return Err(Error::invalid("incorrect registration deduplication"));
        }
        let origin = self.genesis()?;
        let mut last = None;
        for (i, entry) in ordered.iter().enumerate() {
            fields(
                entry,
                &[
                    "core",
                    "height",
                    "rank",
                    "hidden",
                    "stamp",
                    "id",
                    "author",
                    "bounty",
                    "declaration",
                    "locks",
                    "fee",
                    "decision",
                ],
                if current_layout { &[] } else { &["charge"] },
            )?;
            let signed = self.get(stage, "Commitment", &digest(entry, "id")?)?;
            let core = self.get(stage, "CommitmentCore", &digest(entry, "core")?)?;
            let rank = digest(entry, "rank")?;
            let key = (rank, core.id());
            let mut r = Reader::new(self.get(stage, "RegistrationOrder", &rank)?.wire());
            let mut c = Reader::new(core.wire());
            let author = digest(entry, "author")?;
            let decision = match (current_layout, i) {
                (true, 0) => "selected",
                (true, _) => "omitted",
                (false, 0) => "admitted",
                (false, _) => "conflicting-write",
            };
            let version = if current_layout { 6 } else { 2 };
            if !first.contains(&entry["id"])
                || !signed.wire().starts_with(core.wire())
                || last.is_some_and(|previous| previous >= key)
                || u16::decode(&mut r)? != version
                || <[u8; 8]>::decode(&mut r)? != attempt.net
                || Hash::decode(&mut r)? != attempt.anchor
                || u64::decode(&mut r)? != attempt.trial
                || Hash::decode(&mut r)? != seed
                || Hash::decode_exact(r.remaining_bytes())? != core.id()
                || !attempt.matches(version, &mut c)?
                || Hash::decode(&mut c)? != origin.rules
                || Hash::decode(&mut c)? != origin.pool
                || Hash::decode(&mut c)? != author
                || Hash::decode(&mut c)? != author // self-paid
                || Hash::decode(&mut c)? != digest(entry, "hidden")?
                || bool::decode(&mut c)?
                || (current_layout && bool::decode(&mut c)?)
            {
                return Err(Error::invalid("wrong registration domain or order"));
            }
            embedded(
                &mut c,
                self.get(stage, "Declaration", &digest(entry, "declaration")?)?,
            )?;
            if u128::decode(&mut c)? != 0
                || u64::decode_exact(c.remaining_bytes())? != number(entry, "stamp")?
                || number(entry, "height")? != attempt.start
                || entry["fee"] != 0
                || !entry["bounty"].is_null()
                || (!current_layout && entry["charge"] != row.summary["scoring"]["footprint"])
                || entry["locks"] != ordered[0]["locks"]
                || entry["decision"] != decision
            {
                return Err(Error::invalid("incorrect tiny admission"));
            }
            last = Some(key);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_opening(
        &self,
        stage: Stage,
        header: &Header<'_>,
        attempt: Attempt,
        commit: Hash,
        reveal: &Record,
        payload: &Record,
        draw: Hash,
    ) -> Result<()> {
        let current_layout = self.archive() == Archive::Current;
        let version = if current_layout { 6 } else { 2 };
        let mut opening = Reader::new(reveal.wire());
        if !attempt.matches(version, &mut opening)? || Hash::decode(&mut opening)? != commit {
            return Err(Error::invalid("wrong reveal domain"));
        }
        let author = Hash::decode(&mut opening)?;
        if current_layout && Hash::decode(&mut opening)? != draw {
            return Err(Error::invalid("wrong reveal draw"));
        }
        let salt = Hash::decode(&mut opening)?;
        if Hash::decode(&mut opening)? != payload.id()
            || u64::decode(&mut opening)? != payload.wire().len() as u64
            || u32::decode(&mut opening)? != 0
        {
            return Err(Error::invalid("wrong reveal payload"));
        }
        let winner = self.get(stage, "Commitment", &commit)?;
        let mut c = Reader::new(winner.wire());
        if !attempt.matches(version, &mut c)?
            || Hash::decode(&mut c)? != header.rules
            || Hash::decode(&mut c)? != header.pool
            || Hash::decode(&mut c)? != author
            || Hash::decode(&mut c)? != author
        {
            return Err(Error::invalid("wrong commitment domain or author"));
        }
        let hidden = self.get(stage, "EditOpening", &Hash::decode(&mut c)?)?;
        let mut preimage = Reader::new(hidden.wire());
        if !attempt.matches(version, &mut preimage)?
            || Hash::decode(&mut preimage)? != author
            || Hash::decode(&mut preimage)? != salt
            || Hash::decode_exact(preimage.remaining_bytes())? != payload.id()
        {
            return Err(Error::invalid("hidden opening mismatch"));
        }
        Ok(())
    }
}

struct Attempt {
    net: [u8; 8],
    anchor: Hash,
    start: u64,
    trial: u64,
}

impl Attempt {
    fn matches(&self, version: u16, r: &mut Reader<'_>) -> Result<bool> {
        Ok(u16::decode(r)? == version
            && <[u8; 8]>::decode(r)? == self.net
            && Hash::decode(r)? == self.anchor
            && u64::decode(r)? == self.start
            && u64::decode(r)? == self.trial)
    }
}
