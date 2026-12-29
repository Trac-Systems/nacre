//! The 06 sequential hash trajectory and checkpoint proof.

use nacre_codec::{Decode, Encode, Error, Hash, HashContext, Reader, VarU64, h, hash_object};

use crate::{ARITHMETIC, OrderParameters, require_version};

const MAX_SEGMENTS: usize = 1024;
const CHECKPOINT_STEPS: usize = 1024;
const INPUT_BYTES: usize = 50;

/// The exact draw preimage, bound to the checked header at height s.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DrawInput {
    pub network: u32,
    pub fork: u32,
    pub s: u64,
    pub block_id: Hash,
}

/// The exact seed preimage after every sequential step has been checked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SeedInput {
    pub network: u32,
    pub fork: u32,
    pub s: u64,
    pub final_x: Hash,
}

macro_rules! input_wire {
    ($name:ident, $last:ident, $context:ident) => {
        impl $name {
            pub fn hash(&self) -> Hash {
                hash_object(HashContext::$context, self)
            }
        }

        impl Encode for $name {
            fn encode(&self, out: &mut Vec<u8>) {
                1u16.encode(out);
                self.network.encode(out);
                self.fork.encode(out);
                self.s.encode(out);
                self.$last.encode(out);
            }
        }

        impl Decode for $name {
            const MIN_ENCODED_LEN: usize = INPUT_BYTES;
            const MAX_ENCODED_LEN: usize = INPUT_BYTES;

            fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
                require_version(reader, 1)?;
                Ok(Self {
                    network: u32::decode(reader)?,
                    fork: u32::decode(reader)?,
                    s: u64::decode(reader)?,
                    $last: Hash::decode(reader)?,
                })
            }
        }
    };
}

input_wire!(DrawInput, block_id, DrawInput);
input_wire!(SeedInput, final_x, Seed);

impl DrawInput {
    fn finish(&self, final_x: Hash) -> SeedInput {
        SeedInput {
            network: self.network,
            fork: self.fork,
            s: self.s,
            final_x,
        }
    }
}

/// Exactly one hash per segment. The recurrence itself is never encoded.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DelayProof {
    ends: Vec<Hash>,
}

impl DelayProof {
    /// Dimensions of the serial generation and full verification workloads.
    pub fn dimensions(table: &OrderParameters) -> (usize, u64) {
        (table.get("Segments") as usize, table.get("Steps"))
    }

    /// Heap bytes allocated by generation. The version and list count are
    /// written to the caller's buffer only when the proof is encoded.
    pub fn allocation_bytes(table: &OrderParameters) -> Result<u64, Error> {
        table
            .get("Segments")
            .checked_mul(size_of::<Hash>() as u64)
            .ok_or(ARITHMETIC)
    }

    pub fn new(ends: Vec<Hash>, table: &OrderParameters) -> Result<Self, Error> {
        let proof = Self { ends };
        proof.check_count(table)?;
        Ok(proof)
    }

    pub fn ends(&self) -> &[Hash] {
        &self.ends
    }

    fn check_count(&self, table: &OrderParameters) -> Result<(), Error> {
        if self.ends.len() != table.get("Segments") as usize {
            return Err(Error::InvalidValue("delay segment count"));
        }
        Ok(())
    }

    /// Compute the unique proof from its draw input. No attempt-specific data
    /// enters the recurrence. The checked branch fixes the input and eligibility.
    pub fn generate(
        input: &DrawInput,
        table: &OrderParameters,
    ) -> Result<(Self, SeedInput), Error> {
        Ok(Self::generate_while(input, table, || true)?.expect("uninterrupted delay"))
    }

    /// Generate the same proof while the caller still owns the job.
    /// An interrupted trajectory yields no partial proof.
    pub fn generate_while(
        input: &DrawInput,
        table: &OrderParameters,
        mut keep_running: impl FnMut() -> bool,
    ) -> Result<Option<(Self, SeedInput)>, Error> {
        if !keep_running() {
            return Ok(None);
        }
        let (segments, steps) = Self::dimensions(table);
        let mut ends = Vec::new();
        ends.try_reserve_exact(segments)
            .map_err(|_| Error::AllocationFailed)?;
        let mut x = input.hash();
        for _ in 0..segments {
            let Some(end) = segment_while(x, steps, &mut keep_running) else {
                return Ok(None);
            };
            x = end;
            ends.push(x);
        }
        Ok(keep_running().then(|| (Self { ends }, input.finish(x))))
    }

    /// Full sequential recomputation, checking each supplied end. Use
    /// BlockHistory::verify_trial to bind the claims to a checked branch.
    pub fn verify(&self, input: &DrawInput, table: &OrderParameters) -> Result<SeedInput, Error> {
        Ok(self
            .verify_while(input, table, || true)?
            .expect("uninterrupted delay verification"))
    }

    /// Full recomputation for local mining. Stop without deriving a seed if
    /// the work is cancelled while verifying a segment.
    pub fn verify_while(
        &self,
        input: &DrawInput,
        table: &OrderParameters,
        mut keep_running: impl FnMut() -> bool,
    ) -> Result<Option<SeedInput>, Error> {
        self.check_count(table)?;
        let (_, steps) = Self::dimensions(table);
        let mut x = input.hash();
        for expected in &self.ends {
            let Some(end) = segment_while(x, steps, &mut keep_running) else {
                return Ok(None);
            };
            x = end;
            if &x != expected {
                return Err(Error::InvalidValue("delay segment end"));
            }
        }
        Ok(keep_running().then(|| input.finish(x)))
    }

    pub fn decode_with(bytes: &[u8], table: &OrderParameters) -> Result<Self, Error> {
        let mut reader = Reader::new(bytes);
        let proof = Self::decode_count(&mut reader, Some(table.get("Segments")))?;
        if reader.remaining() != 0 {
            return Err(Error::TrailingBytes(reader.remaining()));
        }
        Ok(proof)
    }

    pub(crate) fn decode_count(
        reader: &mut Reader<'_>,
        expected: Option<u64>,
    ) -> Result<Self, Error> {
        require_version(reader, 1)?;
        let count = VarU64::decode(reader)?.0;
        if count == 0 || count > MAX_SEGMENTS as u64 || expected.is_some_and(|n| n != count) {
            return Err(Error::InvalidValue("delay segment count"));
        }
        let count = count as usize;
        reader.require(count.checked_mul(32).ok_or(ARITHMETIC)?)?;
        let mut ends = Vec::new();
        ends.try_reserve_exact(count)
            .map_err(|_| Error::AllocationFailed)?;
        for _ in 0..count {
            ends.push(Hash::decode(reader)?);
        }
        Ok(Self { ends })
    }
}

impl Encode for DelayProof {
    fn encode(&self, out: &mut Vec<u8>) {
        1u16.encode(out);
        VarU64(self.ends.len() as u64).encode(out);
        for end in &self.ends {
            end.encode(out);
        }
    }
}

impl Decode for DelayProof {
    const MIN_ENCODED_LEN: usize = 35;
    const MAX_ENCODED_LEN: usize = 4 + 32 * MAX_SEGMENTS;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        Self::decode_count(reader, None)
    }
}

fn segment_while(start: Hash, steps: u64, keep_running: &mut impl FnMut() -> bool) -> Option<Hash> {
    let mut wire = [0; 34];
    wire[..2].copy_from_slice(&1u16.to_le_bytes());
    wire[2..].copy_from_slice(&start);
    for batch in (0..steps).step_by(CHECKPOINT_STEPS) {
        if !keep_running() {
            return None;
        }
        for _ in 0..(steps - batch).min(CHECKPOINT_STEPS as u64) {
            let x = h(HashContext::DrawStep, &wire);
            wire[2..].copy_from_slice(&x);
        }
    }
    Some(wire[2..].try_into().expect("32 byte hash"))
}
