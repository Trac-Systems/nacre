//! The 08 proof and signer grammar, including the counted 06 Authority field.

use nacre_codec::{Decode, Encode, Error, Reader, VarU64};
use nacre_crypto::{DEFAULT_KEY_BYTES, DEFAULT_SIG_BYTES, Key, Sig, Witness};

use super::AuthRule;

pub const DEFAULT_AUTHORITY_BYTES: usize = 32768;

/// The active 06 byte caps (content sizes, excluding NBE counts).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorityCaps {
    pub authority_bytes: usize,
    pub key_bytes: usize,
    pub sig_bytes: usize,
}

impl Default for AuthorityCaps {
    fn default() -> Self {
        Self {
            authority_bytes: DEFAULT_AUTHORITY_BYTES,
            key_bytes: DEFAULT_KEY_BYTES,
            sig_bytes: DEFAULT_SIG_BYTES,
        }
    }
}

fn check_size(length: u64, max: usize) -> Result<usize, Error> {
    if length > max as u64 {
        return Err(Error::LengthLimit { length, max });
    }
    Ok(length as usize)
}

fn read_counted<'a>(reader: &mut Reader<'a>, max: usize) -> Result<&'a [u8], Error> {
    let length = check_size(VarU64::decode(reader)?.0, max)?;
    reader.take(length)
}

fn decode_witness(reader: &mut Reader<'_>) -> Result<Witness, Error> {
    let (witness, consumed) = Witness::from_nbe_prefix(reader.remaining_bytes())
        .map_err(|_| Error::InvalidValue("witness encoding"))?;
    reader.take(consumed)?;
    Ok(witness)
}

/// Canonical nested `list<Witness,16>`. Slot legality is checked against the
/// selected authority at use. The private representation guarantees that
/// every element can be encoded within its structural field bounds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Proof(Vec<Witness>);

impl Proof {
    pub fn new(witnesses: Vec<Witness>) -> Result<Self, Error> {
        check_size(witnesses.len() as u64, 16)?;
        for witness in &witnesses {
            witness
                .encoded_len()
                .map_err(|_| Error::InvalidValue("witness encoding"))?;
        }
        Ok(Self(witnesses))
    }

    pub fn as_slice(&self) -> &[Witness] {
        &self.0
    }

    pub fn encoded_len(&self) -> usize {
        1 + self
            .0
            .iter()
            .map(|witness| witness.encoded_len().expect("validated proof witness"))
            .sum::<usize>()
    }
}

fn count_len(len: usize) -> usize {
    ((usize::BITS - len.leading_zeros()).div_ceil(7)).max(1) as usize
}

pub(super) fn counted_len(len: usize) -> usize {
    count_len(len) + len
}

impl Encode for Proof {
    fn encode(&self, out: &mut Vec<u8>) {
        VarU64(self.0.len() as u64).encode(out);
        for witness in &self.0 {
            out.extend_from_slice(&witness.to_nbe().expect("validated proof witness"));
        }
    }
}

impl Decode for Proof {
    const MIN_ENCODED_LEN: usize = 1;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let count = check_size(VarU64::decode(reader)?.0, 16)?;
        reader.require(count)?;
        let mut witnesses = Vec::new();
        for _ in 0..count {
            witnesses.push(decode_witness(reader)?);
        }
        Ok(Self(witnesses))
    }
}

/// The signed 08 authority selector. Training delegation's counted fields
/// use the checked hybrid-only types from 09.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Signer {
    Master,
    Session { key_id: u32 },
    Recovery,
    TrainingDelegate { delegate: Box<Key>, grant: Box<Sig> },
}

impl Signer {
    pub fn encode_with_caps(&self, caps: AuthorityCaps, out: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            Self::Master => 0u8.encode(out),
            Self::Session { key_id } => {
                1u8.encode(out);
                key_id.encode(out);
            }
            Self::Recovery => 2u8.encode(out),
            Self::TrainingDelegate { delegate, grant } => {
                let key = delegate
                    .to_nbe(caps.key_bytes)
                    .map_err(|_| Error::InvalidValue("delegate key"))?;
                let sig = grant
                    .to_nbe(caps.sig_bytes)
                    .map_err(|_| Error::InvalidValue("delegation signature"))?;
                3u8.encode(out);
                out.extend_from_slice(&key);
                out.extend_from_slice(&sig);
            }
        }
        Ok(())
    }

    pub fn decode_with_caps(reader: &mut Reader<'_>, caps: AuthorityCaps) -> Result<Self, Error> {
        match u8::decode(reader)? {
            0 => Ok(Self::Master),
            1 => Ok(Self::Session {
                key_id: u32::decode(reader)?,
            }),
            2 => Ok(Self::Recovery),
            3 => Ok(Self::TrainingDelegate {
                delegate: Box::new(
                    Key::from_content(read_counted(reader, caps.key_bytes)?, caps.key_bytes)
                        .map_err(|_| Error::InvalidValue("delegate key"))?,
                ),
                grant: Box::new(
                    Sig::from_content(read_counted(reader, caps.sig_bytes)?, caps.sig_bytes)
                        .map_err(|_| Error::InvalidValue("delegation signature"))?,
                ),
            }),
            tag => Err(Error::UnknownEnumTag(tag)),
        }
    }
}

/// The exact 08 AuthorityContent carried inside a counted 06 Authority.
/// Decoding establishes framing and rule structure; the owning protocol
/// checks the selected signer and all signatures before admitting the object.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorityContent {
    pub signer: Signer,
    pub initial: Option<AuthRule>,
    pub proof: Proof,
}

impl AuthorityContent {
    /// Check the nested training authority without authorizing the signer or
    /// applying the semantic restrictions on the initial account rule.
    pub fn check_training_framing(content: &[u8], caps: AuthorityCaps) -> Result<(), Error> {
        let mut reader = Self::content_reader(content, caps)?;
        match u8::decode(&mut reader)? {
            0 | 2 => {}
            1 => {
                reader.take(4)?;
            }
            3 => {
                let mut key = Reader::new(read_counted(&mut reader, caps.key_bytes)?);
                key.require(1)?;
                let tag = key.remaining_bytes()[0];
                if !matches!(tag, 0 | 1) {
                    return Err(Error::UnknownEnumTag(tag));
                }
                super::decode_public_key(&mut key)?;
                Self::finish(&key)?;
                let grant = read_counted(&mut reader, caps.sig_bytes)?;
                Sig::from_content(grant, caps.sig_bytes)
                    .map_err(|_| Error::InvalidValue("delegation signature"))?;
            }
            tag => return Err(Error::UnknownEnumTag(tag)),
        }
        if bool::decode(&mut reader)? {
            AuthRule::decode_rule(&mut reader, true)?.validate_order()?;
        }
        Proof::decode(&mut reader)?;
        Self::finish(&reader)
    }

    pub fn to_content(&self, caps: AuthorityCaps) -> Result<Vec<u8>, Error> {
        if let Some(rule) = &self.initial {
            rule.validate()?;
        }
        let mut out = Vec::new();
        1u16.encode(&mut out);
        self.signer.encode_with_caps(caps, &mut out)?;
        let length = out.len()
            + 1
            + self.initial.as_ref().map_or(0, AuthRule::encoded_len)
            + self.proof.encoded_len();
        check_size(length as u64, caps.authority_bytes)?;
        self.initial.encode(&mut out);
        self.proof.encode(&mut out);
        debug_assert_eq!(length, out.len());
        Ok(out)
    }

    pub fn from_content(content: &[u8], caps: AuthorityCaps) -> Result<Self, Error> {
        let mut reader = Self::content_reader(content, caps)?;
        let authority = Self {
            signer: Signer::decode_with_caps(&mut reader, caps)?,
            initial: Option::decode(&mut reader)?,
            proof: Proof::decode(&mut reader)?,
        };
        Self::finish(&reader)?;
        Ok(authority)
    }

    fn content_reader(content: &[u8], caps: AuthorityCaps) -> Result<Reader<'_>, Error> {
        check_size(content.len() as u64, caps.authority_bytes)?;
        let mut reader = Reader::new(content);
        let actual = u16::decode(&mut reader)?;
        if actual != 1 {
            return Err(Error::UnsupportedVersion {
                expected: 1,
                actual,
            });
        }
        Ok(reader)
    }

    fn finish(reader: &Reader<'_>) -> Result<(), Error> {
        if reader.remaining() != 0 {
            return Err(Error::TrailingBytes(reader.remaining()));
        }
        Ok(())
    }

    pub fn to_nbe(&self, caps: AuthorityCaps) -> Result<Vec<u8>, Error> {
        let content = self.to_content(caps)?;
        let mut out = Vec::with_capacity(count_len(content.len()) + content.len());
        VarU64(content.len() as u64).encode(&mut out);
        out.extend_from_slice(&content);
        Ok(out)
    }

    pub fn read(reader: &mut Reader<'_>, caps: AuthorityCaps) -> Result<Self, Error> {
        Self::from_content(read_counted(reader, caps.authority_bytes)?, caps)
    }

    pub fn from_nbe(bytes: &[u8], caps: AuthorityCaps) -> Result<Self, Error> {
        let mut reader = Reader::new(bytes);
        let authority = Self::read(&mut reader, caps)?;
        Self::finish(&reader)?;
        Ok(authority)
    }
}
