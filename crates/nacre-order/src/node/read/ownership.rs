use nacre_ledger::{BlockContext, BlockKind, OwnershipReview, SignedTxFrame};

use super::*;

impl<S: CatalogSource, D: Clone> Coordinator<S, D> {
    /// Review the transaction as the first transaction of an ordinary child
    /// of the current checked head. No journal is returned to the caller.
    pub fn review_ownership(&self, at: At, raw: &[u8]) -> Result<(SignedTxFrame, OwnershipReview)> {
        let pin = self.read(Select::Head)?;
        if at != pin.at() {
            return Err(Failure::WrongBranch);
        }
        let parent = &pin.entry.state;
        let order = pin.order;
        let height = at.height.checked_add(1).ok_or(crate::ARITHMETIC)?;
        let (net, rejection) = self.env.domain(order, parent)?;
        if rejection.is_some() || parent.upgrades.due(height).is_some() {
            return Err(Failure::Unsupported);
        }

        let terms = &parent.rules.terms;
        let mut reader = Reader::new(raw);
        let signed = nacre_ledger::SignedTx::read(&mut reader, terms.authority_policy())
            .map_err(|_| Failure::Invalid("ownership transaction"))?;
        if reader.remaining() != 0 || !matches!(signed.tags(), [25..=35]) {
            return Err(Failure::Invalid("ownership transaction"));
        }
        if signed
            .framed_domain()
            .map_err(|_| Failure::Invalid("ownership transaction"))?
            != (net.network_id(), net.fork_id())
        {
            return Err(Failure::WrongBranch);
        }
        let frame = signed
            .sibling_frame(net, height)
            .map_err(|_| Failure::Invalid("ownership transaction expired"))?;

        let limits = order.ordinary_wire_limits()?;
        // Version, empty registration list, one transaction and three empty
        // suffix fields (transition, improvement and items).
        let body_bytes = signed.wire.len() as u128 + 7;
        if body_bytes > limits.body
            || body_bytes + BlockHeader::MIN_ENCODED_LEN as u128 > limits.block
        {
            return Err(Failure::RateLimited);
        }
        let journal = parent.ledger.begin_height_with_upgrades(
            terms,
            BlockContext {
                net,
                genesis: order.genesis_id(),
                parent: at.block_id,
                pool: order.active().pool,
                kind: BlockKind::Ordinary(attempt(net, order.opening()?.0)),
            },
            None,
            parent.upgrades.retiring(),
        )?;
        Ok((frame, journal.review_ownership(&signed)?))
    }
}
