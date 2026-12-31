use nacre_ledger::Receipt;
use nacre_order::{Checkpoint, node::SnapshotIndex};
use nacre_rules::Genesis;

use super::*;

pub(super) const CODECS: &[Codec] = &[
    Codec::new(
        "Genesis",
        Id::Owner(HashContext::Genesis),
        cap::<274>,
        genesis,
    ),
    Codec::new(
        "BlockHeader",
        Id::Owner(HashContext::BlockHeader),
        cap::<3997>,
        header,
    ),
    Codec::new("Checkpoint", Id::Api, cap::<138>, checkpoint),
    Codec::new(
        "Receipt",
        Id::Transport(57),
        cap::<{ 79 + 32 * 290 }>,
        receipt,
    ),
    Codec::new(
        "SnapshotIndex",
        Id::Owner(HashContext::SnapshotIndex),
        cap::<285>,
        snapshot,
    ),
];

fn receipt(context: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    if context.block_authority()?.safety {
        nbe::<nacre_ledger::evidence::SafetyReceipt>(context, bytes, input)
    } else {
        nbe::<Receipt>(context, bytes, input)
    }
}

fn genesis(context: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    let raw = read_bytes(bytes, input)?;
    let genesis = Genesis::decode_exact(&raw).map_err(wire_error)?;
    if genesis.hash() != context.genesis {
        return Err(Code::WrongBranch);
    }
    Ok(())
}

fn header(context: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    let raw = read_bytes(bytes, input)?;
    header_on_branch(context, &decode_header(&raw)?)
}

fn header_on_branch(context: &Context<'_>, header: &HeaderEnvelope) -> Result<()> {
    let fields = header.fields();
    if fields.genesis != context.genesis {
        return Err(Code::WrongBranch);
    }
    context.on_branch((fields.network, fields.fork), fields.height, header.id())
}

fn checkpoint(context: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    let raw = read_bytes(bytes, input)?;
    let checkpoint = Checkpoint::decode_exact(&raw).map_err(wire_error)?;
    if checkpoint.genesis != context.genesis {
        return Err(Code::WrongBranch);
    }
    context.on_branch(
        (checkpoint.network, checkpoint.fork),
        checkpoint.height,
        checkpoint.block_id,
    )
}

fn snapshot(context: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    let raw = read_bytes(bytes, input)?;
    let index = SnapshotIndex::read(&raw).map_err(|_| Code::InvalidArgument)?;
    context.release(index.release())
}
