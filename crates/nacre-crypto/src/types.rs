use crate::{
    Error, Result,
    nbe_min::{self, Reader},
};

/// The public key variants and tags of spec 08 section 3.
#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum PublicKey {
    Hybrid {
        ml_dsa_65: [u8; 1952],
        ed25519: [u8; 32],
    },
    HybridSlh {
        slh_dsa_shake_128s: [u8; 32],
        ed25519: [u8; 32],
    },
    Passkey {
        p256: [u8; 33],
    },
}

impl PublicKey {
    /// NBE encoding as a nested enum (no standalone format version).
    pub fn to_nbe(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Hybrid { ml_dsa_65, ed25519 } => {
                nbe_min::put_u8(&mut out, 0);
                nbe_min::put_fixed(&mut out, ml_dsa_65);
                nbe_min::put_fixed(&mut out, ed25519);
            }
            Self::HybridSlh {
                slh_dsa_shake_128s,
                ed25519,
            } => {
                nbe_min::put_u8(&mut out, 1);
                nbe_min::put_fixed(&mut out, slh_dsa_shake_128s);
                nbe_min::put_fixed(&mut out, ed25519);
            }
            Self::Passkey { p256 } => {
                nbe_min::put_u8(&mut out, 2);
                nbe_min::put_fixed(&mut out, p256);
            }
        }
        out
    }

    /// Structurally decode exactly one nested enum, rejecting trailing bytes or
    /// unknown tags. Call `validate` before admitting the key to an authority.
    pub fn from_nbe(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        let key = match reader.u8()? {
            0 => Self::Hybrid {
                ml_dsa_65: reader.fixed()?,
                ed25519: reader.fixed()?,
            },
            1 => Self::HybridSlh {
                slh_dsa_shake_128s: reader.fixed()?,
                ed25519: reader.fixed()?,
            },
            2 => Self::Passkey {
                p256: reader.fixed()?,
            },
            _ => return Err(Error::InvalidEncoding),
        };
        reader.finish()?;
        Ok(key)
    }
}

/// The signature witness variants and tags of spec 08 section 5.
#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum Witness {
    Hybrid {
        ml_dsa: [u8; 3309],
        ed25519: [u8; 64],
    },
    HybridSlh {
        slh: [u8; 7856],
        ed25519: [u8; 64],
    },
    Passkey {
        authenticator_data: Vec<u8>,
        client_data_json: Vec<u8>,
        sig: [u8; 64],
    },
    Absent,
}

pub(crate) const AUTHENTICATOR_DATA_MAX: usize = 512;
pub(crate) const CLIENT_DATA_JSON_MAX: usize = 1024;

impl Witness {
    /// Length of the nested witness, including its tag and assertion counts.
    pub fn encoded_len(&self) -> Result<usize> {
        Ok(match self {
            Self::Hybrid { ml_dsa, ed25519 } => 1 + ml_dsa.len() + ed25519.len(),
            Self::HybridSlh { slh, ed25519 } => 1 + slh.len() + ed25519.len(),
            Self::Passkey {
                authenticator_data,
                client_data_json,
                sig,
            } => {
                if authenticator_data.len() > AUTHENTICATOR_DATA_MAX
                    || client_data_json.len() > CLIENT_DATA_JSON_MAX
                {
                    return Err(Error::InvalidEncoding);
                }
                // Both assertion field caps are less than 2^14.
                1 + sig.len()
                    + authenticator_data.len()
                    + client_data_json.len()
                    + if authenticator_data.len() < 128 { 1 } else { 2 }
                    + if client_data_json.len() < 128 { 1 } else { 2 }
            }
            Self::Absent => 1,
        })
    }

    /// NBE encoding as a nested enum. Passkey fields must meet their size limits.
    pub fn to_nbe(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(self.encoded_len()?);
        match self {
            Self::Hybrid { ml_dsa, ed25519 } => {
                nbe_min::put_u8(&mut out, 0);
                nbe_min::put_fixed(&mut out, ml_dsa);
                nbe_min::put_fixed(&mut out, ed25519);
            }
            Self::HybridSlh { slh, ed25519 } => {
                nbe_min::put_u8(&mut out, 1);
                nbe_min::put_fixed(&mut out, slh);
                nbe_min::put_fixed(&mut out, ed25519);
            }
            Self::Passkey {
                authenticator_data,
                client_data_json,
                sig,
            } => {
                nbe_min::put_u8(&mut out, 2);
                nbe_min::put_bytes(&mut out, authenticator_data);
                nbe_min::put_bytes(&mut out, client_data_json);
                nbe_min::put_fixed(&mut out, sig);
            }
            Self::Absent => nbe_min::put_u8(&mut out, 3),
        }
        Ok(out)
    }

    /// Decode exactly one nested enum, enforcing length limits and canonical NBE.
    pub fn from_nbe(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        let witness = Self::decode(&mut reader)?;
        reader.finish()?;
        Ok(witness)
    }

    /// Decode one embedded Witness from a larger, bounded protocol field,
    /// returning the exact number of bytes consumed by this nested value.
    pub fn from_nbe_prefix(bytes: &[u8]) -> Result<(Self, usize)> {
        let mut reader = Reader::new(bytes);
        let witness = Self::decode(&mut reader)?;
        Ok((witness, bytes.len() - reader.remaining()))
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self> {
        Ok(match reader.u8()? {
            0 => Self::Hybrid {
                ml_dsa: reader.fixed()?,
                ed25519: reader.fixed()?,
            },
            1 => Self::HybridSlh {
                slh: reader.fixed()?,
                ed25519: reader.fixed()?,
            },
            2 => Self::Passkey {
                authenticator_data: reader.bytes(AUTHENTICATOR_DATA_MAX)?.to_vec(),
                client_data_json: reader.bytes(CLIENT_DATA_JSON_MAX)?.to_vec(),
                sig: reader.fixed()?,
            },
            3 => Self::Absent,
            _ => return Err(Error::InvalidEncoding),
        })
    }
}

/// Default 06 parameter values. Supply the active consensus caps to the codecs.
pub const DEFAULT_KEY_BYTES: usize = 4096;
pub const DEFAULT_SIG_BYTES: usize = 8192;

/// A validated hybrid public key in the counted 06 Key field.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Key(PublicKey);

impl Key {
    pub fn new(key: PublicKey, key_bytes: usize) -> Result<Self> {
        check_hybrid_key_len(&key, key_bytes)?;
        key.validate()?;
        Ok(Self(key))
    }

    pub fn as_public_key(&self) -> &PublicKey {
        &self.0
    }

    /// Check the active content cap before encoding the enclosing count.
    pub fn to_nbe(&self, key_bytes: usize) -> Result<Vec<u8>> {
        check_hybrid_key_len(&self.0, key_bytes)?;
        let mut out = Vec::new();
        nbe_min::put_bytes(&mut out, &self.0.to_nbe());
        Ok(out)
    }

    /// Read exactly one counted 06 Key field, including the minimal count.
    pub fn from_nbe(bytes: &[u8], key_bytes: usize) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        let content = reader.bytes(key_bytes)?;
        reader.finish()?;
        Self::from_content(content, key_bytes)
    }

    /// Validate the contents of a Key field after an enclosing reader has
    /// consumed its canonical count with the active limit.
    pub fn from_content(content: &[u8], key_bytes: usize) -> Result<Self> {
        check_hybrid_content(content, key_bytes)?;
        Self::new(PublicKey::from_nbe(content)?, key_bytes)
    }

    pub fn verify(&self, message: &crate::SigningMessage, sig: &Sig) -> Result<()> {
        self.0.verify(message, &sig.0)
    }
}

/// A hybrid witness in the counted 06 Sig field. The cryptographic signature
/// is checked by matching it to a Key and verifying the signing message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Sig(Witness);

impl Sig {
    pub fn new(witness: Witness, sig_bytes: usize) -> Result<Self> {
        check_hybrid_sig_len(&witness, sig_bytes)?;
        Ok(Self(witness))
    }

    pub fn as_witness(&self) -> &Witness {
        &self.0
    }

    pub fn to_nbe(&self, sig_bytes: usize) -> Result<Vec<u8>> {
        check_hybrid_sig_len(&self.0, sig_bytes)?;
        let mut out = Vec::new();
        nbe_min::put_bytes(&mut out, &self.0.to_nbe()?);
        Ok(out)
    }

    pub fn from_nbe(bytes: &[u8], sig_bytes: usize) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        let content = reader.bytes(sig_bytes)?;
        reader.finish()?;
        Self::from_content(content, sig_bytes)
    }

    /// Validate the contents of a Sig field after an enclosing reader has
    /// consumed its canonical count with the active limit.
    pub fn from_content(content: &[u8], sig_bytes: usize) -> Result<Self> {
        check_hybrid_content(content, sig_bytes)?;
        Self::new(Witness::from_nbe(content)?, sig_bytes)
    }
}

fn check_hybrid_content(content: &[u8], limit: usize) -> Result<()> {
    if content.len() > limit || !matches!(content.first(), Some(0 | 1)) {
        return Err(Error::InvalidEncoding);
    }
    Ok(())
}

fn check_hybrid_key_len(key: &PublicKey, limit: usize) -> Result<()> {
    let encoded_len = match key {
        PublicKey::Hybrid { ml_dsa_65, ed25519 } => 1 + ml_dsa_65.len() + ed25519.len(),
        PublicKey::HybridSlh {
            slh_dsa_shake_128s,
            ed25519,
        } => 1 + slh_dsa_shake_128s.len() + ed25519.len(),
        PublicKey::Passkey { .. } => return Err(Error::InvalidKey),
    };
    if encoded_len > limit {
        return Err(Error::InvalidEncoding);
    }
    Ok(())
}

fn check_hybrid_sig_len(witness: &Witness, limit: usize) -> Result<()> {
    let encoded_len = match witness {
        Witness::Hybrid { ml_dsa, ed25519 } => 1 + ml_dsa.len() + ed25519.len(),
        Witness::HybridSlh { slh, ed25519 } => 1 + slh.len() + ed25519.len(),
        _ => return Err(Error::InvalidSignature),
    };
    if encoded_len > limit {
        return Err(Error::InvalidEncoding);
    }
    Ok(())
}
