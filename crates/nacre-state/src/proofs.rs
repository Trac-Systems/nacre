//! Sparse proof wire records and the settled balance proof boundary.

use crate::{EMPTY_ROOT, KEY_BITS, Key, Proof, StateTree, Terminal, verify_proof};
use nacre_codec::{
    BoundedBytes, Decode, Encode, Error, Hash, HashContext, List, Reader, VarU64, h, impl_nbe_enum,
};

pub const MAX_VALUE_BYTES: usize = 1_048_576;
pub const MAX_LEDGER_PROOF_BYTES: usize = 2_097_152;
const STATE_BYTES: usize = 131;
const MAX_BALANCE_PROOF_BYTES: usize = 2 + 32 + STATE_BYTES + MAX_LEDGER_PROOF_BYTES;

fn require_version(reader: &mut Reader<'_>, expected: u16) -> Result<(), Error> {
    let actual = u16::decode(reader)?;
    if actual != expected {
        return Err(Error::UnsupportedVersion { expected, actual });
    }
    Ok(())
}

fn check_length(length: usize, max: usize) -> Result<(), Error> {
    if length > max {
        return Err(Error::LengthLimit {
            length: length as u64,
            max,
        });
    }
    Ok(())
}

fn require_end(reader: &Reader<'_>) -> Result<(), Error> {
    if reader.remaining() != 0 {
        return Err(Error::TrailingBytes(reader.remaining()));
    }
    Ok(())
}

impl_nbe_enum!(Terminal {
    0 => Empty,
    1 => Leaf { key: Key, value_hash: Hash },
});

/// Checked wire representation of an 08 §2 sparse path. The path is
/// unversioned, including when embedded in a LedgerProof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StateProof(Proof);

impl StateProof {
    pub fn as_proof(&self) -> &Proof {
        &self.0
    }
}

impl TryFrom<Proof> for StateProof {
    type Error = Error;

    fn try_from(proof: Proof) -> Result<Self, Error> {
        check_length(proof.siblings.len(), KEY_BITS)?;
        if proof.siblings.last() == Some(&EMPTY_ROOT) {
            return Err(Error::InvalidValue("state proof deepest sibling"));
        }
        Ok(Self(proof))
    }
}

impl Encode for StateProof {
    fn encode(&self, out: &mut Vec<u8>) {
        VarU64(self.0.siblings.len() as u64).encode(out);
        for sibling in &self.0.siblings {
            sibling.encode(out);
        }
        self.0.terminal.encode(out);
    }
}

impl Decode for StateProof {
    const MIN_ENCODED_LEN: usize = 2;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        Self::try_from(Proof {
            siblings: List::<Hash, KEY_BITS>::decode(reader)?.into_inner(),
            terminal: Terminal::decode(reader)?,
        })
    }
}

/// Versioned 08 §2 envelope carrying the query key, optional counted value
/// and unversioned sparse path. Decoding checks the wire structure; verify
/// against the caller's root, requested key and canonical leaf decoder.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LedgerProof {
    key: Key,
    value: Option<BoundedBytes<MAX_VALUE_BYTES>>,
    proof: StateProof,
}

impl LedgerProof {
    pub fn new(key: Key, value: Option<Vec<u8>>, proof: StateProof) -> Result<Self, Error> {
        let value = value.map(BoundedBytes::new).transpose()?;
        Ok(Self { key, value, proof })
    }

    pub fn key(&self) -> &Key {
        &self.key
    }

    /// The unverified encoded value supplied by the proof.
    pub fn value(&self) -> Option<&[u8]> {
        self.value.as_ref().map(BoundedBytes::as_slice)
    }

    pub fn proof(&self) -> &StateProof {
        &self.proof
    }

    /// Authenticate membership or absence against the external root and
    /// query. For membership, the caller's space-specific decoder must
    /// check the space's version, canonical leaf value and semantics. The callback
    /// receives the requested key and must consume the entire value; absence
    /// invokes no leaf decoder. Typed space/key derivation belongs to the ledger.
    pub fn verify<T>(
        &self,
        root: &Hash,
        key: &Key,
        decode_value: impl FnOnce(&Key, &mut Reader<'_>) -> Result<T, Error>,
    ) -> Result<Option<T>, Error> {
        if &self.key != key {
            return Err(Error::InvalidValue("ledger proof key"));
        }
        let value = self.value();
        if !verify_proof(root, key, value, self.proof.as_proof()) {
            return Err(Error::InvalidValue("ledger proof path"));
        }
        value
            .map(|bytes| {
                // The hashed key doesn't carry a space discriminator. The
                // typed decoder checks the version after identifying the space.
                let mut reader = Reader::new(bytes);
                let decoded = decode_value(key, &mut reader)?;
                require_end(&reader)?;
                Ok(decoded)
            })
            .transpose()
    }
}

impl StateTree {
    /// Build a wire envelope for an existing tree. Leaf codecs are enforced
    /// by the ledger layer when inserting values and when verifying proofs.
    pub fn prove_ledger(&self, key: &Key) -> Result<LedgerProof, Error> {
        let value = self.get(key);
        if let Some(value) = value {
            check_length(value.len(), MAX_VALUE_BYTES)?;
        }
        LedgerProof::new(*key, value.map(<[u8]>::to_vec), self.prove(key).try_into()?)
    }
}

impl Encode for LedgerProof {
    fn encode(&self, out: &mut Vec<u8>) {
        1u16.encode(out);
        self.key.encode(out);
        self.value.encode(out);
        self.proof.encode(out);
    }
}

impl Decode for LedgerProof {
    const MIN_ENCODED_LEN: usize = 37;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        // Bound this embedded record independently of later records in the
        // enclosing reader. Its individual field bounds are smaller still.
        let available = reader.remaining_bytes();
        let mut bounded = Reader::new(&available[..available.len().min(MAX_LEDGER_PROOF_BYTES)]);
        let start = bounded.remaining();
        require_version(&mut bounded, 1)?;
        let proof = Self {
            key: Key::decode(&mut bounded)?,
            value: Option::<BoundedBytes<MAX_VALUE_BYTES>>::decode(&mut bounded)?,
            proof: StateProof::decode(&mut bounded)?,
        };
        reader.take(start - bounded.remaining())?;
        Ok(proof)
    }

    fn decode_exact(bytes: &[u8]) -> Result<Self, Error> {
        check_length(bytes.len(), MAX_LEDGER_PROOF_BYTES)?;
        nacre_codec::decode_exact(bytes)
    }
}

/// Commitments obtained from the caller's checked work BlockHeader or
/// pinned Genesis. Header authentication and branch selection are upstream
/// of this interface. The digest is of the complete settled State.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthenticatedHeader {
    id: Hash,
    state_id: Hash,
}

impl AuthenticatedHeader {
    /// Take both IDs from the same checked block on the selected branch.
    /// Neither ID may be taken from the proof being verified.
    pub fn from_checked_block(block_id: Hash, state_id: Hash) -> Self {
        Self {
            id: block_id,
            state_id,
        }
    }

    /// Use the pinned genesis ID and its initial_state at height zero.
    pub fn from_checked_genesis(genesis_id: Hash, initial_state: Hash) -> Self {
        Self {
            id: genesis_id,
            state_id: initial_state,
        }
    }
}

/// Verify an exact standalone 12 §4.1 BalanceProof v2. The supplied State
/// decoder must validate the complete 131-byte 06 State v2 (including its
/// version and tail flag). The typed ledger exposes a wrapper that supplies
/// both codecs. The ledger root comes from the authenticated State bytes, and
/// the leaf decoder is the same checked callback as for LedgerProof.
pub fn verify_balance_proof<T>(
    encoded: &[u8],
    header: &AuthenticatedHeader,
    key: &Key,
    decode_state: impl FnOnce(&mut Reader<'_>) -> Result<(), Error>,
    decode_value: impl FnOnce(&Key, &mut Reader<'_>) -> Result<T, Error>,
) -> Result<Option<T>, Error> {
    check_length(encoded.len(), MAX_BALANCE_PROOF_BYTES)?;
    let mut reader = Reader::new(encoded);
    require_version(&mut reader, 2)?;
    if Hash::decode(&mut reader)? != header.id {
        return Err(Error::InvalidValue("balance proof block ID"));
    }
    let state_bytes = reader.take(STATE_BYTES)?;
    if h(HashContext::State, state_bytes) != header.state_id {
        return Err(Error::InvalidValue("balance proof State commitment"));
    }
    let mut state_reader = Reader::new(state_bytes);
    require_version(&mut state_reader, 2)?;
    let root = Hash::decode(&mut state_reader)?;
    // Check the 0/1 tail flag after minimum, supply and epoch_supply even
    // when the supplied decoder only consumes the fixed-width bytes.
    state_reader.take(3 * 16)?;
    bool::decode(&mut state_reader)?;
    let mut state_reader = Reader::new(state_bytes);
    decode_state(&mut state_reader)?;
    require_end(&state_reader)?;
    let leaf = LedgerProof::decode_exact(reader.remaining_bytes())?;
    leaf.verify(&root, key, decode_value)
}
