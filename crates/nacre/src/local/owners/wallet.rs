use nacre_ledger::{BountyTest, LedgerKey, LedgerLeaf, SignedTx};

use super::*;
use crate::local::bounty::TEST_KIND;

// Version, list count, all token IDs, and a count and first index per sequence.
const BOUNTY_TEST_BYTES: u64 = 2 + 1 + 4096 * 4 + 16 * (2 + 4);

pub(super) const CODECS: &[Codec] = &[
    Codec::new("Tx", Id::Owner(HashContext::Tx), tx_limit, tx),
    Codec::new("SignedTx", Id::Transport(13), tx_limit, signed_tx),
    Codec::new(
        "SessionRecord",
        Id::Owner(HashContext::StateValue),
        cap::<{ nacre_state::MAX_VALUE_BYTES as u64 }>,
        session,
    ),
    Codec::new(
        "BountyRecord",
        Id::Owner(HashContext::StateValue),
        cap::<{ nacre_state::MAX_VALUE_BYTES as u64 }>,
        bounty,
    ),
    Codec::new(
        TEST_KIND,
        Id::Owner(HashContext::BountyTest),
        cap::<BOUNTY_TEST_BYTES>,
        bounty_test,
    ),
];

fn tx_limit(context: &Context<'_>) -> u64 {
    context
        .parameters
        .value(8, "LargeTxBytes")
        .expect("checked table") as u64
}

fn tx(context: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    let raw = read_bytes(bytes, input)?;
    let net = nacre_ledger::decode_tx(&raw, context.authority()?).map_err(wire_error)?;
    context.domain(net)
}

fn signed_tx(context: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    framed(bytes, input, |r| {
        let signed = SignedTx::read(r, context.authority()?).map_err(wire_error)?;
        context.domain(signed.framed_domain().map_err(wire_error)?)
    })
}

fn session(_: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    framed(bytes, input, |r| {
        let key = LedgerKey::Session {
            account: [0; 32],
            key_id: 0,
        };
        LedgerLeaf::decode_for(&key, r)
            .map(|_| ())
            .map_err(wire_error)
    })
}

fn bounty(_: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    framed(bytes, input, |r| {
        LedgerLeaf::decode_for(&LedgerKey::Bounty([0; 32]), r)
            .map(|_| ())
            .map_err(wire_error)
    })
}

fn bounty_test(_: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    framed(bytes, input, |r| {
        let test = BountyTest::decode(r).map_err(wire_error)?;
        require(test.valid_lengths())
    })
}
