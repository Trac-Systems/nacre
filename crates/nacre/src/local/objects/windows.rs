use nacre_host::windows::{
    commit::Stage,
    files::{Name, ReaderShare},
};

use super::*;
use crate::local::journal::storage::{StageWriter, clear_stages, remove_if_present, writer};

pub(super) fn open_writer(dir: &Directory) -> Result<WriterLock> {
    let writer = match writer(dir, WRITER) {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Err(Code::Busy),
        result => result.map_err(storage_error)?,
    };
    remove_if_present(dir, "incoming").map_err(storage_error)?;
    clear_stages(dir).map_err(storage_error)?;
    Ok(writer)
}

pub(super) fn open_object(dir: &Directory, name: &str) -> io::Result<PrivateFile> {
    let file = PrivateFile::open(dir, name, ReaderShare::Pinned)?;
    file.require_sealed(dir, name)?;
    Ok(file)
}

pub(super) fn remove_object(dir: &Directory, name: &str) -> io::Result<()> {
    let file = match open_object(dir, name) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        result => result?,
    };
    let evidence = file.stamp()?;
    drop(file);
    dir.remove_matching_entry(&Name::text(name)?, evidence)
        .map_err(nacre_host::windows::files::sharing_as_would_block)
}

impl ObjectStore {
    pub(super) fn install(
        &mut self,
        scope: Hash,
        context: &Context<'_>,
        codec: &'static Codec,
        bytes: u64,
        expected: Option<Hash>,
        input: &mut dyn Read,
    ) -> Result<Reference> {
        // An imported ItemDispute is bounded like a generated one (spec 13 §2).
        if codec.name == ITEM_DISPUTE {
            return self.install_item_proof(scope, context, codec, bytes, expected, input);
        }
        self.install_admitted(scope, context, codec, bytes, expected, input, &mut |_| {
            Ok(())
        })
    }

    /// `admit` runs once for a verified object that is not yet stored,
    /// before it is sealed and published.
    #[allow(
        clippy::too_many_arguments,
        reason = "The install inputs plus the admission of a new object"
    )]
    pub(super) fn install_admitted(
        &mut self,
        scope: Hash,
        context: &Context<'_>,
        codec: &'static Codec,
        bytes: u64,
        expected: Option<Hash>,
        input: &mut dyn Read,
        admit: &mut dyn FnMut(u64) -> Result<()>,
    ) -> Result<Reference> {
        codec.check_length(context, bytes)?;
        let space = disk_space(&self.dir).map_err(storage_error)?;
        check_publication_space(bytes, space.allocation_block, space.available_bytes, None)?;
        let mut stage = Stage::create(&self.dir).map_err(storage_error)?;
        let result = (|| {
            let id = {
                let mut staging = Staging {
                    input,
                    output: BufWriter::new(StageWriter::new(&stage)),
                    remaining: bytes,
                };
                let verified = verify_object(codec, context, bytes, &mut staging)
                    .and_then(|id| staging.output.flush().map(|()| id).map_err(storage_error));
                // Do not write anything left in the buffer after verification fails.
                drop(staging.output.into_parts());
                verified?
            };
            if expected.is_some_and(|expected| id != expected) {
                return Err(Code::Unverified);
            }
            let reference = Reference {
                owner: codec.name,
                bytes,
                id,
            };
            match self.verify(scope, context, codec, reference) {
                Ok(_) => return Ok(reference),
                Err(Code::NotFound) => {}
                Err(error) => return Err(error),
            }
            admit(bytes)?;
            stage.seal().map_err(storage_error)?;
            let name = Name::text(&object_name(scope, reference)).map_err(storage_error)?;
            stage
                .publish_new(&self.dir, &name, &mut |_| Ok(()))
                .map_err(io::Error::from)
                .map_err(storage_error)?;
            Ok(reference)
        })();
        let cleanup = stage.discard(&mut |_| Ok(())).map_err(storage_error);
        drop(stage);
        let reference = result?;
        cleanup?;
        self.sync_publication()?;
        Ok(reference)
    }
}
