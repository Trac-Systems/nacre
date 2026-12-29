//! Settlement paths on the branch captured by a read pin.

use nacre_codec::VarU64;
use nacre_ledger::{LedgerKey, LedgerLeaf, SignedTx, verify_balance_proof};
use nacre_state::AuthenticatedHeader;

use super::*;
use crate::BlockVersion;
use crate::proofs::{ANCESTRY_HEADERS, PATH_BYTES, Settlement, witness_id};

impl<D> ReadPin<'_, D> {
    /// Proof context for transactions executed at this checked block, including
    /// the successor column on a successful activation.
    pub fn settlement(&self) -> Result<Settlement<'_>> {
        let block = self.entry.block.as_ref().ok_or(Failure::NotFound)?;
        Ok(Settlement::with_envelope_parameters(
            block.envelope(),
            self.parameters(),
        )?)
    }

    /// Build transaction and receipt paths from authenticated retained bytes and
    /// the receipts produced by replay at this pin.
    pub fn settlement_proofs(&self, index: usize) -> Result<(Vec<u8>, Vec<u8>)> {
        let settlement = self.settlement()?;
        let state = &self.entry.state;
        let rows = &state.history_transactions;
        let target = rows.get(index).ok_or(Failure::NotFound)?;
        let record = self
            .inputs
            .record(&self.at().block_id)
            .ok_or(Failure::MissingData)?;
        let policy = state.rules.terms.authority_policy();
        let mut plan = capacity::Plan::default();
        // Body read, per-transaction framing, Merkle levels, receipt encodings
        // and both proof envelopes can overlap.
        plan.category(capacity::Category::Staging).additional_memory =
            u128::from(record.body_bytes)
                + (archive::RECORD_BUFFER_BYTES + 2 * BlockHeader::MAX_ENCODED_LEN) as u128
                + 8 * policy.large_tx_bytes as u128
                + 512 * rows.len() as u128
                + 5 * PATH_BYTES as u128;
        plan.report(self.capacity_source)?.admit()?;
        let body = self.inputs.load_body(&self.at().block_id)?;
        let mut ids = Vec::with_capacity(rows.len());
        let mut witnesses = Vec::with_capacity(rows.len());
        for row in rows.iter() {
            let raw = body.get(row.wire.clone()).ok_or(Failure::Unverified)?;
            let mut reader = Reader::new(raw);
            let signed = SignedTx::read(&mut reader, policy)?;
            require(reader.remaining() == 0, "retained transaction framing")?;
            ids.push(signed.identity().0);
            witnesses.push(witness_id(&signed));
        }
        let signed = body.get(target.wire.clone()).ok_or(Failure::Unverified)?;
        // The retained settled receipt bytes are the receipt root leaves.
        let receipts: Vec<&[u8]> = rows.iter().map(|row| &*row.receipt).collect();
        Ok(settlement.build_settled(signed, &ids, &witnesses, &receipts, index as u64)?)
    }

    /// Prove presence or absence of a typed ledger leaf at this historical pin.
    pub fn balance_proof(&self, key: &LedgerKey) -> Result<Vec<u8>> {
        let state = self.ledger().state();
        let expected = self
            .header()
            .map_or(self.genesis.initial_state, |h| h.state);
        require(state.hash() == expected, "balance proof State commitment")?;
        let leaf = self.ledger().ledger().prove(key)?;
        let mut out = Vec::new();
        2u16.encode(&mut out);
        self.at().block_id.encode(&mut out);
        state.encode(&mut out);
        leaf.encode(&mut out);
        Ok(out)
    }

    /// Verify a BalanceProof against this pin and the caller's requested key.
    pub fn verify_balance_proof(&self, raw: &[u8], key: &LedgerKey) -> Result<Option<LedgerLeaf>> {
        let commitment = match &self.entry.block {
            Some(block) => {
                AuthenticatedHeader::from_checked_block(block.id(), block.header().state)
            }
            None => AuthenticatedHeader::from_checked_genesis(
                self.genesis.hash(),
                self.genesis.initial_state,
            ),
        };
        Ok(verify_balance_proof(raw, &commitment, key)?)
    }

    /// Encode checked headers from immediately after `ancestor` through this pin.
    pub fn ancestry_page(&self, ancestor: At) -> Result<Vec<u8>> {
        let count = self
            .at()
            .height
            .checked_sub(ancestor.height)
            .ok_or(Failure::WrongBranch)?;
        require((1..=ANCESTRY_HEADERS).contains(&count), "ancestry count")?;
        let prior = self.entry_at(ancestor.height)?;
        if At::from(prior.state.release) != ancestor {
            return Err(Failure::WrongBranch);
        }
        let last = self.entry.block.as_ref().ok_or(Failure::NotFound)?;
        let cap = prior.state.rules.order.get("ObjectLimit");
        let headers = ancestor.height + 1..=self.at().height;
        let mut length = 34 + if count < 128 { 1 } else { 2 };
        for height in headers.clone() {
            let block = self.order.block(height).ok_or(Failure::MissingData)?;
            length += block.header().encoded_len() as u64;
        }
        require(length <= cap, "ancestry bytes")?;
        let mut out = Vec::with_capacity(length as usize);
        (last.version() as u16).encode(&mut out);
        ancestor.block_id.encode(&mut out);
        VarU64(count).encode(&mut out);
        for height in headers {
            let block = self.order.block(height).ok_or(Failure::MissingData)?;
            block.envelope().encode(&mut out);
        }
        Ok(out)
    }

    /// Verify link, domain, retarget and work from an ancestor on this pin.
    /// A page may extend past the pin and needs checked context at transitions.
    pub fn verify_ancestry_page(&self, ancestor: At, page: &[u8], expected: Hash) -> Result<()> {
        let prior = self.entry_at(ancestor.height)?;
        if At::from(prior.state.release) != ancestor {
            return Err(Failure::WrongBranch);
        }
        let mut prefix = Reader::new(page);
        BlockVersion::read(&mut prefix)?;
        if Hash::decode(&mut prefix)? != ancestor.block_id {
            return Err(Failure::WrongBranch);
        }
        let activation = prior
            .state
            .upgrades
            .live
            .values()
            .find_map(|live| live.row.activation);
        self.order
            .check_page(ancestor.height, page, expected, activation, |id| {
                let block = self.nodes.get(id)?.block.as_ref()?;
                (block.header().height <= self.at().height
                    && self.order.id_at(block.header().height) == Some(*id))
                .then(|| block.active_rules())
            })
            .map_err(|error| {
                if error == crate::log::ANCESTRY_RULES_UNAVAILABLE {
                    Failure::Pending
                } else {
                    error.into()
                }
            })
    }
}
