use nacre_codec::{ListProof, VarU64};
use nacre_ledger::{AuthorityPolicy, Receipt, SettlementState, SignedTx, read_item_dispute};
use nacre_order::BlockHeader;
use nacre_state::LedgerProof;

use super::*;

const PATH_BYTES: u64 = 19 + 64 * 32;
const MAX_RECEIPT: u64 = 79 + 32 * 290;
const ANCESTRY_HEADERS: u64 = 128;
const BLOCK_PREFIX: u64 = 34;
const RECEIPT_PREFIX: u64 = 2 + BLOCK_PREFIX;

pub(super) const CODECS: &[Codec] = &[
    Codec::new("BalanceProof", Id::Transport(54), balance_limit, balance).with_endpoint(
        ImportEndpoint {
            prefix_bytes: Some(BLOCK_PREFIX),
            read: balance_endpoint,
        },
    ),
    Codec::new("TxProof", Id::Transport(67), tx_limit, tx).with_endpoint(ImportEndpoint {
        prefix_bytes: Some(BLOCK_PREFIX),
        read: settlement_endpoint,
    }),
    Codec::new("ReceiptProof", Id::Transport(55), receipt_limit, receipt).with_endpoint(
        ImportEndpoint {
            prefix_bytes: Some(RECEIPT_PREFIX),
            read: settlement_endpoint,
        },
    ),
    Codec::new("Ancestry", Id::Transport(56), ancestry_limit, ancestry).with_endpoint(
        ImportEndpoint {
            prefix_bytes: None,
            read: ancestry_endpoint,
        },
    ),
    Codec::new("ItemDispute", Id::Transport(70), dispute_limit, dispute),
];

fn balance_limit(context: &Context<'_>) -> u64 {
    context
        .object_limit()
        .min(165 + 2 + 32 + 1 + 3 + 1_048_576 + 2 + 256 * 32 + 65)
}

fn tx_limit(context: &Context<'_>) -> u64 {
    context.object_limit().min(
        BLOCK_PREFIX + context
            .parameters
            .value(8, "LargeTxBytes")
            .expect("checked table") as u64
            + 2 * PATH_BYTES,
    )
}

fn receipt_limit(context: &Context<'_>) -> u64 {
    context
        .object_limit()
        .min(2 + tx_limit(context) + MAX_RECEIPT + PATH_BYTES)
}

fn ancestry_limit(context: &Context<'_>) -> u64 {
    context
        .object_limit()
        .min(36 + ANCESTRY_HEADERS * BlockHeader::MAX_ENCODED_LEN as u64)
}

/// The §3 inline threshold applies to transport, not to the owner. A pin
/// whose children may use policy 1 can hold ItemDispute 3 up to the 06 bulk
/// envelope. Exact per-target bounds follow after the target is resolved.
fn dispute_limit(context: &Context<'_>) -> u64 {
    match context.reachable_profile() {
        Ok(Profile::Active) => ACTIVE_DISPUTE_BYTES,
        Ok(Profile::Founding) => nacre_codec::exam::SAFETY_DISPUTE_BYTES as u64,
        _ => LEGACY_DISPUTE_BYTES,
    }
}

fn balance_block_id(reader: &mut Reader<'_>) -> Result<Hash> {
    version(reader, 2)?;
    Hash::decode(reader).map_err(wire_error)
}

fn balance_endpoint(bytes: u64, input: &mut dyn Read) -> Result<Hash> {
    framed(bytes, input, balance_block_id)
}

fn settlement_endpoint(bytes: u64, input: &mut dyn Read) -> Result<Hash> {
    framed(bytes, input, |reader| {
        let outer = u16::decode(reader).map_err(wire_error)?;
        // TxProof 4 and ReceiptProof 4 belong to the founding profile.
        require(matches!(outer, 2..=4))?;
        if bytes == RECEIPT_PREFIX {
            version(reader, outer)?;
        }
        Hash::decode(reader).map_err(wire_error)
    })
}

#[test]
fn direct_proofs_locate_block_endpoints() {
    let block = [0x73; 32];
    let payload = b"proof payload";
    for (kind, prefix) in [
        ("BalanceProof", &[2, 0][..]),
        ("TxProof", &[2, 0]),
        ("TxProof", &[3, 0]),
        ("ReceiptProof", &[2, 0, 2, 0]),
        ("ReceiptProof", &[3, 0, 3, 0]),
        ("TxProof", &[4, 0]),
        ("ReceiptProof", &[4, 0, 4, 0]),
    ] {
        let endpoint = codec(kind).unwrap().endpoint.as_ref().unwrap();
        let wire = [prefix, &block, payload].concat();
        let mut input = wire.as_slice();
        assert_eq!(endpoint.read(wire.len() as u64, &mut input), Ok(block));
        assert_eq!(input, payload);
    }
    for (kind, prefix) in [
        ("BalanceProof", &[3, 0][..]),
        ("ReceiptProof", &[3, 0, 2, 0]),
        ("ReceiptProof", &[4, 0, 3, 0]),
        ("TxProof", &[5, 0]),
    ] {
        let endpoint = codec(kind).unwrap().endpoint.as_ref().unwrap();
        let wire = [prefix, &block].concat();
        assert_eq!(
            endpoint.read(wire.len() as u64, &mut wire.as_slice()),
            Err(Code::InvalidArgument)
        );
    }
}

fn at_id(context: &Context<'_>, block: Hash) -> Result<()> {
    if context.at.block_id != block {
        return Err(Code::WrongBranch);
    }
    Ok(())
}

fn balance(context: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    framed(bytes, input, |reader| {
        at_id(context, balance_block_id(reader)?)?;
        SettlementState::decode(reader).map_err(wire_error)?;
        LedgerProof::decode(reader).map_err(wire_error)?;
        Ok(())
    })
}

/// TxProof 2 wraps SignedTx 1, TxProof 3 wraps SignedTx 2 (12:394-435) and
/// TxProof 4 wraps SignedTx 3 under the founding profile (16 Records). The
/// checked replay's framing rules for the block select each.
fn tx_proof_version(policy: AuthorityPolicy) -> u16 {
    policy.transaction_version() + 1
}

fn tx_paths(
    context: &Context<'_>,
    policy: AuthorityPolicy,
    reader: &mut Reader<'_>,
) -> Result<(Hash, ListProof)> {
    version(reader, tx_proof_version(policy))?;
    at_id(context, Hash::decode(reader).map_err(wire_error)?)?;
    let signed = SignedTx::read(reader, policy).map_err(wire_error)?;
    context.domain(signed.framed_domain().map_err(wire_error)?)?;
    let tx = ListProof::decode(reader).map_err(wire_error)?;
    let witness = ListProof::decode(reader).map_err(wire_error)?;
    require(tx.index() == witness.index() && tx.count() == witness.count())?;
    Ok((nacre_codec::h(HashContext::Tx, signed.core), tx))
}

fn tx(context: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    let policy = context.block_authority()?;
    framed(bytes, input, |reader| {
        tx_paths(context, policy, reader).map(|_| ())
    })
}

fn receipt(context: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    let policy = context.block_authority()?;
    framed(bytes, input, |reader| {
        // ReceiptProof 3 nests TxProof 3, so both carry the same version.
        // ReceiptProof 4 nests TxProof 4 around a Receipt 2 leaf.
        version(reader, tx_proof_version(policy))?;
        let (id, tx) = tx_paths(context, policy, reader)?;
        let receipt = if policy.safety {
            nacre_ledger::evidence::SafetyReceipt::decode(reader)
                .map_err(wire_error)?
                .tx_id
        } else {
            Receipt::decode(reader).map_err(wire_error)?.tx_id
        };
        let path = ListProof::decode(reader).map_err(wire_error)?;
        require(receipt == id && path.index() == tx.index() && path.count() == tx.count())
    })
}

fn ancestry_prefix(reader: &mut Reader<'_>) -> Result<(BlockVersion, Hash, u64)> {
    let page = match u16::decode(reader).map_err(wire_error)? {
        6 => BlockVersion::Prepared,
        7 => BlockVersion::Active,
        8 => BlockVersion::Founding,
        _ => return Err(Code::InvalidArgument),
    };
    let parent = Hash::decode(reader).map_err(wire_error)?;
    let count = VarU64::decode(reader).map_err(wire_error)?.0;
    if count > ANCESTRY_HEADERS {
        return Err(Code::TooLarge);
    }
    require(count > 0)?;
    Ok((page, parent, count))
}

fn ancestry_header<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8]> {
    reader
        .take(header_len(reader.remaining_bytes())?)
        .map_err(wire_error)
}

fn ancestry_endpoint(bytes: u64, input: &mut dyn Read) -> Result<Hash> {
    framed(bytes, input, |reader| {
        let (page, _, count) = ancestry_prefix(reader)?;
        for _ in 1..count {
            ancestry_header(reader)?;
        }
        let last = decode_header(ancestry_header(reader)?)?;
        require(last.version() == page)?;
        Ok(last.id())
    })
}

/// Ancestry 6, or 7 for a page ending under active rules. Each header keeps
/// its own historical version, which its checked block ID authenticates.
fn ancestry(context: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    framed(bytes, input, |reader| {
        let (page, mut parent, count) = ancestry_prefix(reader)?;
        let mut prior_height: Option<u64> = None;
        let mut last = page;
        for _ in 0..count {
            let envelope = decode_header(ancestry_header(reader)?)?;
            let header = envelope.fields();
            require(
                header.height > 0
                    && header.parent == parent
                    && prior_height
                        .is_none_or(|height| height.checked_add(1) == Some(header.height)),
            )?;
            if context.history.release_at(header.height - 1)?.block_id != parent {
                return Err(Code::WrongBranch);
            }
            // The checked Release at each height supplies the historical fork.
            let id = envelope.id();
            context.on_branch((header.network, header.fork), header.height, id)?;
            if header.genesis != context.genesis {
                return Err(Code::WrongBranch);
            }
            parent = id;
            prior_height = Some(header.height);
            last = envelope.version();
        }
        require(last == page)?;
        at_id(context, parent)
    })
}

/// 06:1089-1110, at most 64 siblings and 2648 bytes.
const LEGACY_DISPUTE_BYTES: u64 = 2648;

fn dispute(context: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    let reachable = context.reachable_profile()?;
    framed(bytes, input, |reader| {
        if reachable == Profile::Prepared {
            // Every target reachable from this pin uses the older encoding.
            return legacy_dispute(reader);
        }
        if reachable == Profile::Founding {
            // A founding network never leaves the founding profile.
            return safety_dispute(reader);
        }
        let raw = reader.remaining_bytes();
        let target: Hash = raw
            .get(2..34)
            .ok_or(Code::InvalidArgument)?
            .try_into()
            .expect("hash width");
        let block = dispute_target(context, target)?;
        match Profile::of_block(block.version()) {
            Profile::Prepared => legacy_dispute(reader),
            Profile::Active => active_dispute(reader, block.fields()).map(|_| ()),
            Profile::Founding => safety_dispute(reader),
        }
    })
}

fn legacy_dispute(reader: &mut Reader<'_>) -> Result<()> {
    read_item_dispute(reader).map(|_| ()).map_err(wire_error)
}

/// ItemDispute 4 of the founding profile: one wide row and its path.
fn safety_dispute(reader: &mut Reader<'_>) -> Result<()> {
    nacre_codec::exam::SafetyDispute::decode(reader)
        .map(|_| ())
        .map_err(wire_error)
}

/// Select the format using the target's checked header, including retained
/// rows from a branch that is no longer selected.
fn dispute_target(context: &Context<'_>, target: Hash) -> Result<HeaderEnvelope> {
    if target == context.at.block_id {
        return context.checked_block();
    }
    if let Some(header) = context.history.retained_item_header(target) {
        return Ok(header.clone());
    }
    match context.history.block_height(target)? {
        Some(_) => Err(Code::WrongBranch),
        None => Err(Code::MissingData),
    }
}
