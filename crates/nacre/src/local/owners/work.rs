use std::io::BufReader;

use nacre_edit::{Declaration, EditPayload};
use nacre_ledger::{AuthorityCaps, AuthorityContent};
use nacre_order::node::TrainingWire;
use nacre_rules::trials::{RevealCore, TrainingContext, TrainingVersion, decode_context_for};
use nacre_scorer::Vector;
use nacre_store::{Region, WireReader};

use super::*;

pub(super) const CODECS: &[Codec] = &[
    Codec::new(
        "Commitment",
        Id::Owner(HashContext::Commit),
        cap::<{ u64::MAX }>,
        commitment,
    ),
    Codec::new(
        "Reveal",
        Id::Owner(HashContext::Reveal),
        cap::<262_144>,
        reveal,
    ),
    Codec::new(
        "EditPayload",
        Id::Owner(HashContext::EditPayload),
        payload_limit,
        payload,
    ),
    Codec::new(
        "Vector",
        Id::Owner(HashContext::ScoreVector),
        cap::<{ Vector::MAX_ENCODED_LEN as u64 }>,
        nbe::<Vector>,
    ),
    Codec::new(
        "Region",
        Id::Api,
        cap::<{ Region::MAX_ENCODED_LEN as u64 }>,
        region,
    ),
];

fn payload_limit(context: &Context<'_>) -> u64 {
    u64::try_from(context.edit_limits.payload_bytes).unwrap_or(u64::MAX)
}

fn payload(context: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    EditPayload::read_sized(input, bytes, &context.edit_limits)
        .map(|_| ())
        .map_err(|_| Code::InvalidArgument)
}

fn region(_: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    let raw = read_bytes(bytes, input)?;
    Region::decode(&raw)
        .map(|_| ())
        .map_err(|_| Code::InvalidArgument)
}

/// The leading u16 only locates the trial. The checked trial's frozen
/// rules then select the version, and the two must agree (06:169-190).
fn claimed_version(raw: &[u8]) -> Result<TrainingVersion> {
    match raw {
        [6, 0, ..] => Ok(TrainingVersion::Prepared),
        [7, 0, ..] => Ok(TrainingVersion::Active),
        _ => Err(Code::InvalidArgument),
    }
}

fn training_wire(
    context: &Context<'_>,
    record: TrainingContext,
    version: TrainingVersion,
    last_start: u64,
) -> Result<TrainingWire> {
    if record.start > last_start || record.net.0 != context.at.network {
        return Err(Code::WrongBranch);
    }
    let wire = context.history.training_at(record.start)?;
    let attempt = wire.attempt;
    if record.net != (attempt.net.network_id(), attempt.net.fork_id())
        || record.anchor != attempt.anchor
        || record.trial != attempt.trial
    {
        return Err(Code::WrongBranch);
    }
    require(wire.authority.training_version == version)?;
    Ok(wire)
}

fn commitment(context: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    // The checked trial determines the wire limits for the remaining fields.
    let mut prefix = [0; 58];
    input.read_exact(&mut prefix).map_err(read_error)?;
    let version = claimed_version(&prefix)?;
    let record = decode_context_for(&mut Reader::new(&prefix), version).map_err(wire_error)?;
    let wire = training_wire(
        context,
        record,
        version,
        context.at.height.saturating_add(1),
    )?;
    if u128::from(bytes) > wire.commitment_bytes {
        return Err(Code::TooLarge);
    }
    let remaining = u128::from(bytes) - prefix.len() as u128;
    let mut r = WireReader::new(BufReader::new(input), remaining);
    // CommitmentCore fields after the TrainingContext.
    r.fixed::<64>().map_err(stream_error)?; // Rules and pool.
    let author = r.fixed::<32>().map_err(stream_error)?;
    let payer = r.fixed::<32>().map_err(stream_error)?;
    r.fixed::<32>().map_err(stream_error)?; // Hidden binding.
    for _ in 0..2 {
        if r.bool().map_err(stream_error)? {
            r.fixed::<32>().map_err(stream_error)?; // Bounty or expected model.
        }
    }
    Declaration::read_registration(&mut r, &wire.edit).map_err(|error| match error {
        nacre_edit::Error::Store(nacre_store::Error::Io(error)) | nacre_edit::Error::Io(error) => {
            read_error(error)
        }
        _ => Code::InvalidArgument,
    })?;
    r.fixed::<24>().map_err(stream_error)?; // Fee and stamp.
    read_authority(&mut r, wire.authority.caps)?;
    let sponsored = r.bool().map_err(stream_error)?;
    require(sponsored == (author != payer))?;
    if sponsored {
        read_authority(&mut r, wire.authority.caps)?;
    }
    // Buffered reads may have fetched bytes the owner parser did not consume.
    require(r.used() == remaining)
}

fn read_authority(r: &mut WireReader<impl Read>, caps: AuthorityCaps) -> Result<()> {
    let len = r.count(u64::MAX as u128).map_err(stream_error)?;
    if len > caps.authority_bytes {
        return Err(Code::TooLarge);
    }
    r.require(len as u128).map_err(stream_error)?;
    let mut raw = Vec::new();
    raw.try_reserve_exact(len).map_err(|_| Code::Unavailable)?;
    raw.resize(len, 0);
    r.exact(&mut raw).map_err(stream_error)?;
    AuthorityContent::from_content(&raw, caps).map_err(wire_error)?;
    Ok(())
}

fn stream_error(error: nacre_store::Error) -> Code {
    match error {
        nacre_store::Error::Io(error) => read_error(error),
        nacre_store::Error::Encoding(error) => wire_error(error),
        _ => Code::InvalidArgument,
    }
}

fn reveal(context: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    framed(bytes, input, |r| {
        let version = claimed_version(r.remaining_bytes())?;
        let reveal = RevealCore::decode_for(r, version).map_err(wire_error)?;
        let wire = training_wire(context, reveal.context, version, context.at.height)?;
        if bytes > wire.authority.reveal_bytes as u64 {
            return Err(Code::TooLarge);
        }
        AuthorityContent::read(r, wire.authority.caps).map_err(wire_error)?;
        Ok(())
    })
}
