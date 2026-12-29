use crate::{Error, Result};
use nacre_codec::{Decode, Encode, Error as CodecError, Hash, HashContext, Reader, h};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read, path::Path};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Artifact {
    pub name: &'static str,
    pub length: u64,
    pub sha256: Hash,
}

pub const ARTIFACTS: [Artifact; 3] = [
    Artifact {
        name: "tokenizer.json",
        length: 20217442,
        sha256: [
            0x19, 0xe7, 0x73, 0x64, 0x8c, 0xb4, 0xe6, 0x5d, 0xe8, 0x66, 0x0e, 0xa6, 0x36, 0x5e,
            0x10, 0xac, 0xca, 0x11, 0x2d, 0x42, 0xa8, 0x54, 0x92, 0x3d, 0xf9, 0x3d, 0xb4, 0xa6,
            0xf3, 0x33, 0xa8, 0x2d,
        ],
    },
    Artifact {
        name: "tokenizer_config.json",
        length: 761,
        sha256: [
            0x98, 0xb1, 0x27, 0x15, 0x74, 0xf4, 0x1a, 0xbf, 0x89, 0x42, 0x7a, 0xe2, 0xdd, 0xa0,
            0x30, 0xd9, 0x4d, 0xc9, 0x47, 0x8f, 0x0e, 0xdc, 0x5a, 0x8b, 0xd2, 0x40, 0xdb, 0x21,
            0x3c, 0x6f, 0xd5, 0xfc,
        ],
    },
    Artifact {
        name: "chat_template.jinja",
        length: 10950,
        sha256: [
            0x0c, 0x40, 0x99, 0xf3, 0x38, 0x2d, 0x6c, 0x92, 0x70, 0x0d, 0xfb, 0x99, 0x72, 0x50,
            0x25, 0x36, 0x09, 0x66, 0xfd, 0x73, 0x03, 0x2f, 0x0e, 0xcf, 0x32, 0x37, 0x7c, 0x0d,
            0x9e, 0x63, 0x09, 0xc5,
        ],
    },
];

pub const TOKENIZER_ID: Hash = [
    0xf3, 0xf6, 0xed, 0x0c, 0x91, 0xb5, 0xc1, 0x29, 0xec, 0x31, 0xd3, 0x54, 0x1d, 0x75, 0x8f, 0x19,
    0xcd, 0x69, 0x4a, 0x0e, 0x47, 0x3a, 0x8e, 0xef, 0xf9, 0xc3, 0xec, 0x1a, 0xed, 0x82, 0xc1, 0xdd,
];

/// Spec 01 tokenizer commitment: v:u16 LE, profile:u8, then three raw
/// (length:u64LE,SHA-256) pairs.
pub fn tokenizer_preimage() -> [u8; 123] {
    preimage(&ARTIFACTS)
}

fn preimage(artifacts: &[Artifact; 3]) -> [u8; 123] {
    let mut output = [0; 123];
    output[..2].copy_from_slice(&1u16.to_le_bytes());
    // Profile 0 is the third byte. There is no array count.
    for (fields, artifact) in output[3..]
        .as_chunks_mut::<40>()
        .0
        .iter_mut()
        .zip(artifacts)
    {
        fields[..8].copy_from_slice(&artifact.length.to_le_bytes());
        fields[8..].copy_from_slice(&artifact.sha256);
    }
    output
}

/// The fixed tokenizer profile 0 commitment, shared by both model profiles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TokenizerBundle(());

impl TokenizerBundle {
    pub fn pinned() -> std::result::Result<Self, CodecError> {
        let bundle = Self(());
        if bundle.hash() != TOKENIZER_ID {
            return Err(CodecError::InvalidValue("pinned tokenizer identity"));
        }
        Ok(bundle)
    }

    pub fn hash(&self) -> Hash {
        h(HashContext::Tokenizer, &tokenizer_preimage())
    }

    /// Verify the actual raw files in pin order, including their SHA-256
    /// digests and lengths, before using them as tokenizer dependencies.
    pub fn verify_files(&self, directory: impl AsRef<Path>) -> Result<()> {
        load(directory.as_ref()).map(|_| ())
    }

    /// Verify one reached raw file independently of the rest of the bundle.
    pub fn verify_file(&self, directory: &Path, digest: Hash) -> Result<()> {
        let pin = ARTIFACTS
            .iter()
            .find(|pin| pin.sha256 == digest)
            .ok_or(Error::Invalid("tokenizer file digest"))?;
        verify_artifact(pin, &read_artifact(directory, pin)?)
    }

    /// Verify the reached artifact on a caller's already opened handle.
    pub fn verify_artifact(&self, digest: Hash, input: impl Read, length: u64) -> Result<()> {
        let pin = ARTIFACTS
            .iter()
            .find(|pin| pin.sha256 == digest)
            .ok_or(Error::Invalid("tokenizer file digest"))?;
        if length != pin.length {
            return Err(Error::Pin(pin.name));
        }
        read_pinned(input, pin).map(|_| ())
    }
}

impl Encode for TokenizerBundle {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&tokenizer_preimage());
    }
}

impl Decode for TokenizerBundle {
    const MIN_ENCODED_LEN: usize = 123;

    fn decode(reader: &mut Reader<'_>) -> std::result::Result<Self, CodecError> {
        let bundle = Self::pinned()?;
        if reader.take(Self::MIN_ENCODED_LEN)? != tokenizer_preimage() {
            return Err(CodecError::InvalidValue("unsupported tokenizer bundle"));
        }
        Ok(bundle)
    }
}

pub(crate) fn load(directory: &Path) -> Result<(Vec<u8>, Hash)> {
    load_files(|name| File::open(directory.join(name)))
}

pub(crate) fn load_files(
    mut open: impl FnMut(&str) -> std::io::Result<File>,
) -> Result<(Vec<u8>, Hash)> {
    load_artifacts(|pin| read_file(open(pin.name)?, pin))
}

pub(crate) fn load_artifacts<E: From<Error>>(
    mut read: impl FnMut(&Artifact) -> std::result::Result<Vec<u8>, E>,
) -> std::result::Result<(Vec<u8>, Hash), E> {
    let mut tokenizer = Vec::new();
    for pin in &ARTIFACTS {
        let bytes = read(pin)?;
        verify_artifact(pin, &bytes)?;
        if pin.name == "tokenizer.json" {
            tokenizer = bytes;
        }
    }
    let id = h(HashContext::Tokenizer, &tokenizer_preimage());
    if id != TOKENIZER_ID {
        return Err(Error::Invalid("tokenizer identity").into());
    }
    Ok((tokenizer, id))
}

fn read_artifact(directory: &Path, pin: &Artifact) -> Result<Vec<u8>> {
    read_file(File::open(directory.join(pin.name))?, pin)
}

fn read_file(file: File, pin: &Artifact) -> Result<Vec<u8>> {
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() != pin.length {
        return Err(Error::Pin(pin.name));
    }
    let bytes = read_pinned(&file, pin)?;
    if file.metadata()?.len() != pin.length {
        return Err(Error::Pin(pin.name));
    }
    Ok(bytes)
}

fn read_pinned(input: impl Read, pin: &Artifact) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(pin.length as usize);
    input.take(pin.length).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != pin.length || Sha256::digest(&bytes).as_slice() != pin.sha256 {
        return Err(Error::Pin(pin.name));
    }
    Ok(bytes)
}

fn verify_artifact(pin: &Artifact, bytes: &[u8]) -> Result<()> {
    if bytes.len() as u64 != pin.length || Sha256::digest(bytes).as_slice() != pin.sha256 {
        return Err(Error::Pin(pin.name));
    }
    Ok(())
}
