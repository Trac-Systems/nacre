use nacre_ledger::{
    read_announcement, read_provider_dispute, read_service_request, read_service_response,
    read_signed_total,
};
use nacre_scorer::{Generation, T};

use super::*;

pub(super) const CODECS: &[Codec] = &[
    Codec::new("Announcement", Id::Transport(58), cap::<8386>, announcement),
    Codec::new(
        "Request",
        Id::Owner(HashContext::InferRequest),
        cap::<{ 4 * T as u64 + 308 }>,
        request,
    ),
    Codec::new(
        "Response",
        Id::Api,
        cap::<{ 4 * T as u64 + 8252 }>,
        response,
    ),
    Codec::new(
        "Generation",
        Id::Owner(HashContext::InferOutput),
        cap::<{ 4 * T as u64 }>,
        nbe::<Generation>,
    ),
    Codec::new("ChatPrompt", Id::Api, cap::<{ 4 * T as u64 }>, chat_prompt),
    Codec::new("SignedTotal", Id::Api, cap::<7990>, signed_total),
    Codec::new("DisputeEvidence", Id::Transport(64), large_tx, evidence),
];

fn large_tx(context: &Context<'_>) -> u64 {
    context
        .parameters
        .value(8, "LargeTxBytes")
        .expect("checked table") as u64
}

fn service_net(context: &Context<'_>, net: nacre_crypto::Net) -> Result<()> {
    context.domain((net.network_id(), net.fork_id()))
}

fn announcement(context: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    framed(bytes, input, |r| {
        let net = read_announcement(r, context.authority()?.caps.sig_bytes).map_err(wire_error)?;
        service_net(context, net)
    })
}

fn request(context: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    framed(bytes, input, |r| {
        let net = read_service_request(r).map_err(wire_error)?;
        service_net(context, net)
    })
}

fn response(context: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    framed(bytes, input, |r| {
        let net =
            read_service_response(r, context.authority()?.caps.sig_bytes).map_err(wire_error)?;
        service_net(context, net)
    })
}

fn signed_total(context: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    framed(bytes, input, |r| {
        let net = read_signed_total(r, context.authority()?.caps.sig_bytes).map_err(wire_error)?;
        service_net(context, net)
    })
}

fn evidence(context: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    framed(bytes, input, |r| {
        version(r, 1)?;
        let mut receipt = Reader::new(r.remaining_bytes());
        version(&mut receipt, 1)?;
        let net = (
            u32::decode(&mut receipt).map_err(wire_error)?,
            u32::decode(&mut receipt).map_err(wire_error)?,
        );
        context.domain(net)?;
        read_provider_dispute(r, context.authority()?.caps).map_err(wire_error)
    })
}

fn chat_prompt(_: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    framed(bytes, input, |reader| {
        let count = nacre_codec::VarU64::decode(reader).map_err(wire_error)?.0;
        require((2..T as u64).contains(&count) && count * 4 == reader.remaining() as u64)?;
        for _ in 0..count - 2 {
            require(u32::decode(reader).map_err(wire_error)? < nacre_text::DECODED_VOCAB_SIZE)?;
        }
        for id in nacre_text::GENERATION_SUFFIX {
            require(u32::decode(reader).map_err(wire_error)? == id)?;
        }
        Ok(())
    })
}
