use nacre_export::{ExportIndex, MAX_FILE_BYTES, ObjectLimit};
use nacre_store::{CHUNK_BYTES, Chunk, Patch};

use super::*;

pub(super) const CODECS: &[Codec] = &[
    Codec::owner_digest("Chunk", cap::<{ CHUNK_BYTES as u64 + 5 }>, chunk),
    Codec::new(
        "Release",
        Id::Owner(HashContext::Release),
        cap::<82>,
        release,
    ),
    Codec::new("Settings", Id::Api, cap::<65_536>, settings),
    Codec::new(
        "Patch",
        Id::Owner(HashContext::Patch),
        cap::<{ u64::MAX }>,
        patch,
    ),
    Codec::owner_digest("ExportIndex", cap::<{ u64::MAX }>, index),
    Codec::new(
        "ExportFile",
        Id::Owner(HashContext::ExportFile),
        cap::<MAX_FILE_BYTES>,
        file,
    ),
];

fn chunk(_: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<Hash> {
    require(nacre_p2p::gossip::possible_length(16, bytes))?;
    let chunk = Chunk::read(input).map_err(|_| Code::InvalidArgument)?;
    Ok(chunk.digest())
}

fn release(context: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    let raw = read_bytes(bytes, input)?;
    context.release(Release::decode(&raw).map_err(|_| Code::InvalidArgument)?)
}

fn settings(_: &Context<'_>, bytes: u64, _: &mut dyn Read) -> Result<()> {
    // F32 is the only published codec. Its settings are the empty raw string.
    require(bytes == 0)
}

fn patch(context: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    let patch = Patch::read_sized(input, u128::from(bytes)).map_err(|_| Code::InvalidArgument)?;
    context.release(*patch.source())?;
    context.release(*patch.target())
}

fn index(context: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<Hash> {
    let manifest = context.manifest.ok_or(Code::MissingData)?;
    let release = context.history.release_at(context.at.height)?;
    if context.local_export {
        let limit = ObjectLimit::new(context.object_limit()).map_err(|_| Code::Unverified)?;
        return ExportIndex::read_f32(input, bytes, limit, &release, manifest)
            .map(|index| index.id())
            .map_err(|_| Code::InvalidArgument);
    }
    let mut hash = nacre_codec::Hasher::new(HashContext::ExportIndex);
    ExportIndex::visit_published_files(
        HashReader { input, hash: &mut hash },
        bytes,
        ObjectLimit::INITIAL,
        &release,
        manifest,
        |_| Ok(()),
    )
    .map_err(|_| Code::InvalidArgument)?;
    Ok(hash.finalize())
}

fn file(_: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    require(bytes > 0)?;
    require(io::copy(input, &mut io::sink()).map_err(read_error)? == bytes)
}
