use nacre_codec::{Decode, Encode, Hash, Reader, h_fixture_unchecked};
use nacre_store::Region;

use crate::{Error, Result};

/// Name to place in the Recipe's optimizer field for this approximate engine.
pub const APPROXIMATE_OPTIMIZER: &str = "approximate-cpu-sgd-v1";
const VERSION: u16 = 2;
// The largest SettingsBytes allowed by spec 04. The active rule set may have
// a smaller limit; the higher-level recipe encoder applies that limit.
const MAX_SETTINGS_BYTES: usize = 65_536;

/// Local workbench budgets. Graph limits apply to reachable differentiable
/// nodes before backpropagation. Caller objectives also bound their own
/// forward construction and detached constant inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub region_cells: u64,
    pub graph_nodes: u32,
    pub graph_elements: u64,
}

/// Versioned, deterministic settings for a run of approximate CPU SGD.
/// The enclosing Recipe records the method (including its implementation
/// version), ordered probe/data references and contributor origin. Replaying
/// uses the same base snapshot, objective, inputs, CPU backend build and
/// thread configuration. Approximate Candle arithmetic may vary across
/// backends or hosts; these bytes never replace the canonical edit values.
#[derive(Clone, Debug, PartialEq)]
pub struct ReplayMetadata {
    pub region: Region,
    /// A zero hash means no random draws, as in spec 04.
    pub seed: Hash,
    pub steps: u32,
    pub learning_rate: f64,
    pub limits: Limits,
    /// Opaque versioned method-specific settings; no private prompts, raw
    /// data or credentials belong here or in the enclosing Recipe.
    pub objective_settings: Vec<u8>,
}

impl ReplayMetadata {
    pub(crate) fn validate(&self) -> Result<()> {
        if self.steps == 0 || !self.learning_rate.is_finite() || self.learning_rate <= 0.0 {
            return Err(Error::Invalid("step count or learning rate"));
        }
        let cells = self.region.cells()?;
        if cells > u128::from(self.limits.region_cells)
            || cells > u128::from(self.limits.graph_elements)
            || self.limits.graph_nodes == 0
        {
            return Err(Error::Limit("declared region or graph"));
        }
        if self.objective_settings.len() > MAX_SETTINGS_BYTES {
            return Err(Error::Limit("replay settings"));
        }
        Ok(())
    }

    /// Opaque deterministic Recipe.settings bytes: version, embedded Region,
    /// seed, steps, binary64 learning rate bits, three limits, u32 byte count
    /// and exact method-specific settings. The Recipe.seed must equal `seed`.
    pub fn encode_settings(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut bytes = VERSION.encode_to_vec();
        self.region.write(&mut bytes)?;
        self.seed.encode(&mut bytes);
        self.steps.encode(&mut bytes);
        self.learning_rate.to_bits().encode(&mut bytes);
        self.limits.region_cells.encode(&mut bytes);
        self.limits.graph_nodes.encode(&mut bytes);
        self.limits.graph_elements.encode(&mut bytes);
        (self.objective_settings.len() as u32).encode(&mut bytes);
        bytes.extend(&self.objective_settings);
        if bytes.len() > MAX_SETTINGS_BYTES {
            return Err(Error::Limit("replay settings"));
        }
        Ok(bytes)
    }

    pub fn decode_settings(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_SETTINGS_BYTES {
            return Err(Error::Limit("replay settings"));
        }
        let mut input = Reader::new(bytes);
        let region = match u16::decode(&mut input)? {
            1 => Region::decode_legacy_from(&mut input)?,
            VERSION => Region::decode_from(&mut input)?,
            _ => return Err(Error::Invalid("optimizer version")),
        };
        let metadata = Self {
            region,
            seed: Hash::decode(&mut input)?,
            steps: u32::decode(&mut input)?,
            learning_rate: f64::from_bits(u64::decode(&mut input)?),
            limits: Limits {
                region_cells: u64::decode(&mut input)?,
                graph_nodes: u32::decode(&mut input)?,
                graph_elements: u64::decode(&mut input)?,
            },
            objective_settings: {
                let size = u32::decode(&mut input)? as usize;
                input.take(size)?.to_vec()
            },
        };
        if input.remaining() != 0 {
            return Err(Error::Invalid("trailing optimizer settings"));
        }
        metadata.validate()?;
        Ok(metadata)
    }
}

/// Reconstruct and validate an edit's explicit and implicit footprint from
/// its encoded payload and exact trial anchor. Region ordinals are resolved
/// after the payload's structural step, just as at registration.
pub fn replay_edit_footprint(
    anchor: &nacre_store::PinnedVersion,
    context: nacre_edit::TrialContext,
    payload: &[u8],
    edit_selector: u16,
    limits: &nacre_edit::Limits,
) -> nacre_edit::Result<nacre_edit::CheckedDeclaration> {
    let length =
        u64::try_from(payload.len()).map_err(|_| nacre_edit::Error::Limit("payload bytes"))?;
    replay_edit_footprint_sized(anchor, context, payload, length, edit_selector, limits)
}

/// Replay an exact-length payload from a bounded transport or file.
pub fn replay_edit_footprint_sized(
    anchor: &nacre_store::PinnedVersion,
    context: nacre_edit::TrialContext,
    payload: impl std::io::Read,
    length: u64,
    edit_selector: u16,
    limits: &nacre_edit::Limits,
) -> nacre_edit::Result<nacre_edit::CheckedDeclaration> {
    let edit = nacre_edit::EditPayload::read_sized(payload, length, limits)?;
    edit.declaration(anchor.release().point.height, limits)?
        .check_under_selector(anchor, context, edit_selector, limits)
}

/// Counter-based deterministic random draws, separate for each optimizer step.
/// All 32 seed bytes are used. This never touches Candle's global RNG.
/// The algorithm and the LE byte layout are fixed by optimizer version 1.
#[derive(Debug)]
pub struct StepRandom {
    seed: Hash,
    step: u32,
    counter: u64,
}

impl StepRandom {
    pub(crate) fn new(seed: Hash, step: u32) -> Self {
        Self {
            seed,
            step,
            counter: 0,
        }
    }

    pub fn next_u64(&mut self) -> Result<u64> {
        if self.seed == [0; 32] {
            return Err(Error::Invalid("random draw without seed"));
        }
        let mut bytes = [0; 44];
        bytes[..32].copy_from_slice(&self.seed);
        bytes[32..36].copy_from_slice(&self.step.to_le_bytes());
        bytes[36..].copy_from_slice(&self.counter.to_le_bytes());
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or(Error::Limit("random draws"))?;
        // Local workbench randomness, never a protocol object: unregistered domain.
        let digest = h_fixture_unchecked("approximate-sgd-random-v1", &bytes);
        Ok(u64::from_le_bytes(
            digest[..8].try_into().expect("eight bytes"),
        ))
    }

    /// Binary32 uniform draw in [0,1), using exactly 24 random bits.
    pub fn uniform_f32(&mut self) -> Result<f32> {
        Ok((self.next_u64()? >> 40) as f32 * (1.0 / 16_777_216.0))
    }
}
