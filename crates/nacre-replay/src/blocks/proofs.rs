//! Tiny monetary transitions and the balance proofs attached to each row.
//! The ledger integration also derives every posting from its own journal.
use std::collections::BTreeMap;

use nacre_codec::{BoundedBytes, Decode, Encode, HashContext, List, Reader, Versioned, h};
use nacre_rewards::{BLOCK_PAY, MATURITY, MonetaryState, block_awards, closing_supply, reward};
use nacre_rules::State;
use serde_json::{Value, json};

use super::{
    Archive, Block, Error, Hash, Header, Result, Stage, Traces, amount, array, digest, fields,
    summary_hash,
};
use crate::metadata::unsigned;

fn account_key(id: Hash) -> Hash {
    h(HashContext::StateKey, &[&[1][..], &id].concat())
}

// 08 §2, root-to-terminal siblings. A singleton on an absence path
// must share the traversed prefix but differ from the requested key.
fn verify_path(bytes: &[u8], root: Hash, key: Hash, value: Option<&[u8]>) -> Result<()> {
    let mut r = Reader::new(bytes);
    if Versioned::<Hash, 1>::decode(&mut r)?.0 != key
        || Option::<BoundedBytes<1024>>::decode(&mut r)?
            .as_ref()
            .map(BoundedBytes::as_slice)
            != value
    {
        return Err(Error::invalid("wrong proof query or value"));
    }
    let siblings = List::<Hash, 256>::decode(&mut r)?;
    let siblings = siblings.as_slice();
    if siblings.last() == Some(&[0; 32]) {
        return Err(Error::invalid("noncanonical sparse path"));
    }
    let bit = |k: &Hash, i: usize| k[i / 8] & (0x80 >> (i % 8)) != 0;
    let mut node = match u8::decode(&mut r)? {
        0 if value.is_none() => [0; 32],
        1 => {
            let witness = Hash::decode(&mut r)?;
            let digest = Hash::decode(&mut r)?;
            let matches = match value {
                Some(v) => witness == key && h(HashContext::StateValue, v) == digest,
                None => {
                    witness != key && (0..siblings.len()).all(|i| bit(&witness, i) == bit(&key, i))
                }
            };
            if !matches {
                return Err(Error::invalid("incorrect terminal leaf"));
            }
            h(HashContext::StateLeaf, &[witness, digest].concat())
        }
        _ => return Err(Error::invalid("invalid proof terminal")),
    };
    for (depth, &sibling) in siblings.iter().enumerate().rev() {
        let pair = if bit(&key, depth) {
            [sibling, node]
        } else {
            [node, sibling]
        };
        node = h(HashContext::StateNode, &pair.concat());
    }
    if r.remaining() != 0 || node != root {
        return Err(Error::invalid("incorrect ledger proof or trailing bytes"));
    }
    Ok(())
}

impl Traces {
    fn balance_path(&self, stage: Stage, id: &Value, block: Hash, state: &State) -> Result<&[u8]> {
        let proof = self.get(stage, "BalanceProof", &summary_hash(Some(id), "balance")?)?;
        let leaf = summary_hash(proof.inputs().get("leaf"), "ledger proof")?;
        let path = self.get(stage, "LedgerProof", &leaf)?.wire();
        let mut r = Reader::new(proof.wire());
        if Versioned::<Hash, 2>::decode(&mut r)?.0 != block
            || State::decode(&mut r)? != *state
            || r.remaining_bytes() != path
        {
            return Err(Error::invalid("incorrect balance proof link"));
        }
        Ok(path)
    }

    pub(super) fn genesis_proof(&self) -> Result<()> {
        let file = self.file(Stage::Genesis);
        let Some([proof]) = file
            .summary("balance_proofs")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
        else {
            return Err(Error::invalid("expected one genesis proof"));
        };
        let keys = file.summary("test_only_keys").expect("required field");
        let account = digest(&keys[0], "account")?;
        self.get(Stage::Genesis, "AuthRule", &account)?;
        let state = self.initial_state()?;
        let path = self.balance_path(Stage::Genesis, proof, file.tip(), &state)?;
        verify_path(path, state.ledger, account_key(account), None)
    }

    pub(super) fn verify_money(
        &self,
        stage: Stage,
        row: &Block,
        header: &Header<'_>,
        state: &State,
        parent: &State,
    ) -> Result<()> {
        let money = &row.summary["settlement"];
        let (gross, epoch_supply, tail) = if row.improved() {
            reward(
                header.improvements,
                MonetaryState {
                    supply: parent.supply,
                    epoch_supply: parent.epoch_supply,
                    tail: u8::from(parent.tail),
                },
            )
            .map_err(|e| Error::invalid(e.to_string()))?
        } else {
            (0, parent.epoch_supply, u8::from(parent.tail))
        };
        let awards = block_awards(gross, 0).map_err(|e| Error::invalid(e.to_string()))?;
        let mut credits = BTreeMap::from([(header.producer, awards.producer)]);
        if row.improved() {
            let gain = header.gain;
            let pool = awards.authors;
            if money["payout"]
                != json!({"pay":[unsigned(pool)],"floors":[unsigned(pool)],"remainders":[0],"extra":0,
                "q":unsigned(pool/u128::from(gain)),"r":unsigned(pool%u128::from(gain)),"total_gain":gain})
            {
                return Err(Error::invalid("wrong author payout"));
            }
            if pool != 0 {
                let author = digest(&row.summary["improvement"]["ordered"][0], "author")?;
                let credit = credits.entry(author).or_default();
                *credit = credit
                    .checked_add(pool)
                    .ok_or_else(|| Error::invalid("award overflow"))?;
            }
        } else if !money["payout"].is_null() {
            return Err(Error::invalid("ordinary payout"));
        }
        let expected = State {
            ledger: digest(money, "ledger")?,
            supply: closing_supply(parent.supply, 0, awards.mint)
                .map_err(|e| Error::invalid(e.to_string()))?,
            epoch_supply,
            tail: tail != 0,
            ..parent.clone()
        };
        if *state != expected
            || amount(money, "opening_supply")? != parent.supply
            || row.closing_supply != state.supply
            || amount(money, "mint")? != awards.mint
            || amount(money, "gross")? != gross
            || amount(money, "block_pay")? != BLOCK_PAY
            || amount(money, "producer_pay")? != awards.producer
            || amount(money, "base_before")? != parent.base_rate
            || amount(money, "base_after")? != state.base_rate
            || ["admission", "bond", "burned", "tips", "tx_units"]
                .iter()
                .any(|key| money[key] != 0)
        {
            return Err(Error::invalid("wrong settlement or state"));
        }
        let unlock = row
            .height
            .checked_add(MATURITY)
            .ok_or_else(|| Error::invalid("maturity overflow"))?;
        let mut expected_credits = BTreeMap::new();
        for (account, credit) in credits {
            let subject = [&[17][..], &unlock.to_le_bytes(), &account].concat();
            let key = h(HashContext::StateKey, &subject);
            let value = [&[1, 0][..], &credit.to_le_bytes()].concat();
            expected_credits.insert(key, value);
            let due = [&[21][..], &unlock.to_le_bytes(), &[17], &key].concat();
            let event = [&[1, 0, 0][..], &credit.to_le_bytes(), &account].concat();
            expected_credits.insert(h(HashContext::StateKey, &due), event);
        }
        let changes = array(money, "changes")?;
        let proofs = array(&row.summary["proofs"], "balances")?;
        let fact_count = 1 + usize::from(row.improved());
        if changes.len() != fact_count + expected_credits.len() || proofs.len() != changes.len() + 1
        {
            return Err(Error::invalid("wrong number of postings or proofs"));
        }
        let mut previous_key: Option<&[u8]> = None;
        for (proof, change) in proofs.iter().zip(changes) {
            fields(change, &["space", "key", "value", "leaf"], &[])?;
            let key = self.get(stage, "StateKey", &digest(change, "key")?)?;
            let value = self.get(stage, "StateValue", &digest(change, "value")?)?;
            let leaf = self.get(stage, "StateLeaf", &digest(change, "leaf")?)?;
            if key.wire().first().copied().map(u64::from) != change["space"].as_u64()
                || leaf.wire() != [key.id(), value.id()].concat()
                || previous_key.is_some_and(|previous| previous >= key.wire())
            {
                return Err(Error::invalid("incorrect posting"));
            }
            previous_key = Some(key.wire());
            match key.wire()[0] {
                17 | 21 if expected_credits.remove(&key.id()).as_deref() == Some(value.wire()) => {}
                22 if row.improved() => {
                    let commit = digest(&row.summary["improvement"]["ordered"][0], "id")?;
                    let author = digest(&row.summary["improvement"]["ordered"][0], "author")?;
                    let current_layout = self.archive() == Archive::Current;
                    let mut fact = (if current_layout { 2u16 } else { 1 }).encode_to_vec();
                    row.height.encode(&mut fact);
                    if current_layout {
                        0u64.encode(&mut fact);
                    } else {
                        0u16.encode(&mut fact);
                    }
                    author.encode(&mut fact);
                    header.gain.encode(&mut fact);
                    false.encode(&mut fact); // This fixture has no bounty.
                    if key.wire()[1..] != commit || value.wire() != fact {
                        return Err(Error::invalid("incorrect acceptance fact"));
                    }
                }
                23 if key.wire()[1..] == row.height.to_le_bytes() => {
                    let fact = [&[1, 0][..], &header.gain.to_le_bytes(), &row.model].concat();
                    if value.wire() != fact {
                        return Err(Error::invalid("incorrect block fact"));
                    }
                }
                _ => return Err(Error::invalid("unexpected posting")),
            }
            let path = self.balance_path(stage, proof, row.id, state)?;
            verify_path(path, state.ledger, key.id(), Some(value.wire()))?;
        }
        let path = self.balance_path(stage, &proofs[changes.len()], row.id, state)?;
        verify_path(path, state.ledger, account_key(header.producer), None)?;
        if row.improved() {
            let truncated = row.malformed("ledger_proof")?;
            if path.split_last().map(|(_, rest)| rest) != Some(truncated.as_slice())
                || verify_path(&truncated, state.ledger, account_key(header.producer), None).is_ok()
            {
                return Err(Error::invalid("expected truncated ledger path"));
            }
        }
        Ok(())
    }
}
