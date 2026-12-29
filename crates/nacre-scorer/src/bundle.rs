//! The exact 03 scorer commitment used by 10 RuleSet.scorer.

use nacre_codec::{Decode, Encode, Error, Hash, HashContext, Reader, hash_object};

use crate::{
    P,
    nonlinear::{
        Coefficients, INVERSE_ROOTS, InverseRoot, PRODUCTION_INVERSE_ROOTS, ProductionInverseRoot,
        coefficients_hash, inverse_root_hash, production_inverse_root_hash,
    },
};

pub const COEFFICIENTS_HASH: Hash = [
    0xc8, 0x81, 0xbe, 0x4b, 0x3f, 0xab, 0x29, 0x11, 0x2e, 0x95, 0x5f, 0x54, 0xfc, 0x5e, 0x7a, 0x69,
    0xc9, 0x97, 0x44, 0x45, 0xa7, 0x41, 0x48, 0x98, 0xa9, 0x28, 0x37, 0x1e, 0x04, 0xa4, 0x73, 0x42,
];
pub const INVERSE_ROOT_HASH: Hash = [
    0x12, 0xf0, 0xd7, 0x1a, 0x0b, 0x30, 0xd2, 0x2d, 0xd6, 0x5f, 0xd1, 0x7b, 0x83, 0x00, 0xd0, 0xa9,
    0xd1, 0x33, 0x00, 0xc7, 0xb9, 0x57, 0x88, 0x3f, 0x8b, 0xa9, 0xae, 0xb0, 0xd2, 0xda, 0x1e, 0x61,
];
pub const SCORER_ID: Hash = [
    0xc3, 0xfb, 0x1c, 0x73, 0xce, 0x71, 0xdd, 0xfc, 0x55, 0x6e, 0xc9, 0x97, 0xc2, 0x0e, 0x45, 0xe8,
    0xd6, 0x00, 0xbc, 0x2d, 0x99, 0x42, 0xec, 0x60, 0x7b, 0x59, 0xd1, 0x99, 0xc8, 0xbc, 0xa8, 0x45,
];

pub const PRODUCTION_INVERSE_ROOT_HASH: Hash = [
    0x7d, 0x85, 0x5b, 0x2f, 0x42, 0x72, 0xf4, 0x16, 0xcc, 0xd5, 0xce, 0x33, 0x85, 0x52, 0xa8, 0xb9,
    0x87, 0xe8, 0x6c, 0x73, 0xd3, 0x0c, 0xc3, 0xb3, 0x12, 0x84, 0xc9, 0xf4, 0x40, 0x88, 0xd8, 0xff,
];
pub const PRODUCTION_SCORER_ID: Hash = [
    0xd3, 0x17, 0x80, 0x31, 0x3d, 0x50, 0x88, 0x7a, 0x8d, 0x54, 0x80, 0x25, 0xc5, 0x4e, 0x07, 0x3d,
    0xcf, 0x69, 0x20, 0x31, 0x49, 0xca, 0xb4, 0x71, 0x13, 0xdf, 0x7c, 0xe5, 0x32, 0x26, 0x38, 0xcd,
];

/// Pinned arithmetic and cost rules selected for the manifest version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScorerBundle {
    version: u16,
}

impl ScorerBundle {
    /// Tiny and historical format-1 commitment.
    pub fn pinned() -> Result<Self, Error> {
        Self::for_version(1)
    }

    pub fn production() -> Result<Self, Error> {
        Self::for_version(2)
    }

    pub fn for_manifest(manifest: &nacre_store::Manifest) -> Result<Self, Error> {
        Self::for_version(manifest.format())
    }

    fn for_version(version: u16) -> Result<Self, Error> {
        let bundle = Self { version };
        let (roots, actual, expected): (&[(usize, u32)], Hash, Hash) = match version {
            1 => (&INVERSE_ROOTS, inverse_root_hash(), SCORER_ID),
            2 => (
                &PRODUCTION_INVERSE_ROOTS,
                production_inverse_root_hash(),
                PRODUCTION_SCORER_ID,
            ),
            _ => return Err(Error::InvalidValue("unsupported scorer version")),
        };
        if coefficients_hash() != COEFFICIENTS_HASH || actual != bundle.inverse_root_id() {
            return Err(Error::InvalidValue("pinned scorer table hash"));
        }
        let target = 4 * (P as u128).pow(2);
        for &(n, v) in roots {
            let twice = 2 * u128::from(v);
            let low = n as u128 * (twice - 1).pow(2);
            let high = n as u128 * (twice + 1).pow(2);
            if !(low < target && target < high || v % 2 == 0 && (low == target || high == target)) {
                return Err(Error::InvalidValue("inverse-root rounding"));
            }
        }
        if bundle.hash() != expected {
            return Err(Error::InvalidValue("pinned scorer identity"));
        }
        Ok(bundle)
    }

    pub fn hash(&self) -> Hash {
        hash_object(HashContext::Scorer, self)
    }

    pub fn inverse_root_id(&self) -> Hash {
        if self.version == 2 {
            PRODUCTION_INVERSE_ROOT_HASH
        } else {
            INVERSE_ROOT_HASH
        }
    }

    /// Check supplied NBE table preimages against the verified local tables.
    pub fn verify_tables(&self, coefficients: &[u8], inverse_root: &[u8]) -> Result<(), Error> {
        let roots = if self.version == 2 {
            ProductionInverseRoot.encode_to_vec()
        } else {
            InverseRoot.encode_to_vec()
        };
        if coefficients != Coefficients.encode_to_vec() || inverse_root != roots {
            return Err(Error::InvalidValue("scorer table preimage"));
        }
        Ok(())
    }
}

impl Encode for ScorerBundle {
    fn encode(&self, out: &mut Vec<u8>) {
        1u16.encode(out);
        COEFFICIENTS_HASH.encode(out);
        self.inverse_root_id().encode(out);
        self.version.encode(out);
        self.version.encode(out);
    }
}

impl Decode for ScorerBundle {
    const MIN_ENCODED_LEN: usize = 70;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let bytes = reader.take(Self::MIN_ENCODED_LEN)?;
        let version = u16::from_le_bytes([bytes[66], bytes[67]]);
        let bundle = Self::for_version(version)?;
        if bytes != bundle.encode_to_vec() {
            return Err(Error::InvalidValue("unsupported scorer bundle"));
        }
        Ok(bundle)
    }
}
