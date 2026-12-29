//! Generated-answer rule data and shadow evaluation.
//!
//! The prepared ledger only uses the policy-0 scoring and settlement path.

mod difficulty;
mod scoring;

pub use difficulty::{
    CheckedHeight, Difficulty, DifficultyError, FactorTotals, LayoutPrice, Observation, PanelCost,
    Price, STORED_STRATA, SampleRate,
};
pub use scoring::{
    BandStatistics, OutcomeStatistics, PairedBand, PairedOutcome, VarianceTerm,
    score_outcome_bands, score_outcomes,
};

use nacre_codec::{
    Decode, Encode, Error, Hash, HashContext, Reader, VarU64,
    exam::{DRAW_BYTES, DRAW_ROWS, DrawReceipt, decode_draw_rows},
    hash_object, impl_nbe_struct,
};

use crate::require_version;

pub const FACTORS: [u16; 8] = [1, 2, 4, 8, 16, 32, 64, 126];
pub const INITIAL_FAMILIES: u64 = 32;
pub const MAX_SCALE: u32 = 8192;
pub const MAX_POOL_BYTES: usize = 1_048_576;
const FAMILY_BYTES: usize = 12;
// Header, seven buckets with one shard each, and the Suites commitment.
const MIN_POOL_PREFIX_BYTES: usize = 5 + 1 + 7 * (1 + 4 + 1 + 32) + 32;
// At the maximum, the registry count takes three bytes.
const MAX_FAMILIES: usize = (MAX_POOL_BYTES - MIN_POOL_PREFIX_BYTES - 18 - 3) / FAMILY_BYTES;

const fn count_bytes(count: u64) -> usize {
    1 + (u64::BITS - (count | 1).leading_zeros() - 1) as usize / 7
}

#[cfg(test)]
thread_local! {
    // Generated job derivations, so pricing tests can show that sizing never expands.
    static JOB_EXPANSIONS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn job_expansions() -> u64 {
    JOB_EXPANSIONS.with(std::cell::Cell::get)
}

const INVALID_REGISTRY: Error = Error::InvalidValue("outcome registry");
const INVALID_PLAN: Error = Error::InvalidValue("outcome plan");

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FamilyClass {
    Short,
    Retrieval,
}
nacre_codec::impl_nbe_enum!(FamilyClass { 0 => Short, 1 => Retrieval });

impl FamilyClass {
    pub const fn jobs(self) -> u32 {
        match self {
            Self::Short => 16,
            Self::Retrieval => 64,
        }
    }

    pub const fn input_ids(self, factor: u16) -> usize {
        let factor = factor as usize;
        match self {
            Self::Short => 512 * factor,
            Self::Retrieval => 8192 * factor,
        }
    }

    pub const fn output_ids(factor: u16) -> usize {
        128 * factor as usize
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Family {
    pub id: u64,
    pub generator: u16,
    pub class: FamilyClass,
    pub enabled: bool,
}
impl_nbe_struct!(Family {
    id: u64,
    generator: u16,
    class: FamilyClass,
    enabled: bool
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Registry(Vec<Family>);

impl Registry {
    pub fn launch() -> Self {
        Self(
            (0..INITIAL_FAMILIES)
                .map(|id| Family {
                    id,
                    generator: 1,
                    class: if id == 3 {
                        FamilyClass::Retrieval
                    } else {
                        FamilyClass::Short
                    },
                    enabled: false,
                })
                .collect(),
        )
    }

    /// Build a roster supplied by the Rules definition or a shadow pilot.
    /// Authority to use those bytes on chain is checked at upgrade admission.
    pub fn new(families: Vec<Family>) -> Result<Self, Error> {
        if !(INITIAL_FAMILIES as usize..=MAX_FAMILIES).contains(&families.len())
            || families
                .iter()
                .take(INITIAL_FAMILIES as usize)
                .map(|family| family.id)
                .ne(0..INITIAL_FAMILIES)
            || families.iter().any(|family| family.generator == 0)
            || families.windows(2).any(|pair| pair[0].id >= pair[1].id)
        {
            return Err(INVALID_REGISTRY);
        }
        Ok(Self(families))
    }

    /// Validate the classes for the launch families when using generator 1.
    pub fn check_generator_one_classes(&self) -> Result<(), Error> {
        if self.0.iter().take(INITIAL_FAMILIES as usize).any(|family| {
            family.generator == 1 && (family.class == FamilyClass::Retrieval) != (family.id == 3)
        }) {
            return Err(INVALID_REGISTRY);
        }
        Ok(())
    }

    pub fn families(&self) -> &[Family] {
        &self.0
    }

    pub fn family(&self, id: u64) -> Result<&Family, Error> {
        self.0
            .binary_search_by_key(&id, |family| family.id)
            .map(|index| &self.0[index])
            .map_err(|_| Error::InvalidValue("unknown outcome family ID"))
    }

    pub fn enabled_count(&self) -> usize {
        self.0.iter().filter(|family| family.enabled).count()
    }

    /// Reduced rational allowance for one family, including disabled entries.
    pub fn weight(&self, id: u64) -> Result<(u64, u64), Error> {
        Ok(if self.family(id)?.enabled {
            (1, 16 * self.enabled_count() as u64)
        } else {
            (0, 1)
        })
    }

    /// Pool 3 appends precisely these bytes to the existing catalog fields.
    pub fn encode_extension(&self) -> Result<Vec<u8>, Error> {
        self.require_active()?;
        let mut raw = Vec::new();
        2u16.encode(&mut raw);
        for factor in FACTORS {
            factor.encode(&mut raw);
        }
        VarU64(self.0.len() as u64).encode(&mut raw);
        for family in &self.0 {
            family.encode(&mut raw);
        }
        Ok(raw)
    }

    /// Verify the authenticated roster, including disabled entries.
    pub fn decode_extension(raw: &[u8], expected: &Self) -> Result<Self, Error> {
        expected.require_active()?;
        let mut reader = Reader::new(raw);
        require_version(&mut reader, 2)?;
        for factor in FACTORS {
            if u16::decode(&mut reader)? != factor {
                return Err(INVALID_REGISTRY);
            }
        }
        if VarU64::decode(&mut reader)?.0 != expected.0.len() as u64
            || reader.remaining() != expected.0.len() * FAMILY_BYTES
        {
            return Err(INVALID_REGISTRY);
        }
        for family in &expected.0 {
            if Family::decode(&mut reader)? != *family {
                return Err(INVALID_REGISTRY);
            }
        }
        Ok(expected.clone())
    }

    fn require_active(&self) -> Result<(), Error> {
        if self.enabled_count() == 0 {
            return Err(Error::InvalidValue("empty active outcome registry"));
        }
        Ok(())
    }

    /// Check roster continuity after Rules authorization. For RuleData the
    /// entire roster must match. Rules authorization also authenticates the
    /// semantics and the evidence pin outside this data type.
    pub fn check_successor(&self, next: &Self, rules_upgrade: bool) -> Result<(), Error> {
        if !rules_upgrade {
            return if self == next {
                Ok(())
            } else {
                Err(INVALID_REGISTRY)
            };
        }
        next.require_active()?;
        if self.enabled_count() == 0
            && next
                .0
                .iter()
                .map(|&family| Family {
                    enabled: false,
                    ..family
                })
                .ne(Self::launch().0)
        {
            return Err(INVALID_REGISTRY);
        }
        if self.0.len() > next.0.len()
            || self.0.iter().zip(&next.0).any(|(old, new)| {
                new.id != old.id
                    || new.generator < old.generator
                    || (new.class != old.class && new.generator == old.generator)
            })
        {
            return Err(INVALID_REGISTRY);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Plan {
    scale: u32,
    levels: Vec<u8>,
}

impl Plan {
    pub fn new(registry: &Registry, scale: u32, levels: Vec<u8>) -> Result<Self, Error> {
        let plan = Self { scale, levels };
        plan.validate(registry)?;
        Ok(plan)
    }

    fn validate(&self, registry: &Registry) -> Result<(), Error> {
        let scale = self.scale;
        let levels = &self.levels;
        if levels.len() != registry.0.len()
            || levels
                .iter()
                .any(|&level| usize::from(level) >= FACTORS.len())
            || scale > MAX_SCALE
            || (scale > 0 && (!scale.is_power_of_two() || registry.enabled_count() == 0))
            || (scale == 1
                && registry
                    .0
                    .iter()
                    .zip(levels)
                    .any(|(family, &level)| family.enabled && level > 0))
        {
            return Err(INVALID_PLAN);
        }
        Ok(())
    }

    pub fn initial(registry: &Registry) -> Self {
        Self {
            scale: 0,
            levels: vec![0; registry.0.len()],
        }
    }

    pub fn scale(&self) -> u32 {
        self.scale
    }

    pub fn levels(&self) -> &[u8] {
        &self.levels
    }

    pub fn decode_exact(raw: &[u8], registry: &Registry) -> Result<Self, Error> {
        if raw.len() != Self::wire_bytes(registry) {
            return Err(INVALID_PLAN);
        }
        let mut reader = Reader::new(raw);
        let plan = Self::read(&mut reader, registry)?;
        if reader.remaining() != 0 {
            return Err(Error::TrailingBytes(reader.remaining()));
        }
        Ok(plan)
    }

    pub fn wire_bytes(registry: &Registry) -> usize {
        let count = registry.0.len();
        6 + count_bytes(count as u64) + count
    }

    fn read(reader: &mut Reader<'_>, registry: &Registry) -> Result<Self, Error> {
        require_version(reader, 2)?;
        let scale = u32::decode(reader)?;
        let count = registry.0.len();
        if VarU64::decode(reader)?.0 != count as u64 {
            return Err(INVALID_PLAN);
        }
        Self::new(registry, scale, reader.take(count)?.to_vec())
    }

    pub fn schedule(&self, registry: &Registry) -> Result<Schedule, Error> {
        self.validate(registry)?;
        let mut rows = DRAW_ROWS as u64;
        let mut bands = Vec::new();
        if self.scale > 0 {
            for (&family, &level) in registry.0.iter().zip(&self.levels) {
                if !family.enabled {
                    continue;
                }
                let jobs = family.class.jobs() * self.scale;
                let quota = if level == 0 { jobs } else { jobs / 2 };
                let mut push = |level| {
                    bands.push(Band {
                        family,
                        level,
                        quota,
                        first: rows,
                    });
                    rows += u64::from(quota);
                };
                push(0);
                if level > 0 {
                    push(level);
                }
            }
        }
        Ok(Schedule { bands, rows })
    }

    /// Retain levels even for disabled IDs. New IDs start at zero.
    pub fn successor(
        &self,
        old: &Registry,
        next: &Registry,
        rules_upgrade: bool,
    ) -> Result<Self, Error> {
        self.validate(old)?;
        old.check_successor(next, rules_upgrade)?;
        if old == next {
            return Ok(self.clone());
        }
        if old.enabled_count() == 0 {
            return Ok(Self::initial(next));
        }
        let mut levels = self.levels.clone();
        levels.resize(next.0.len(), 0);
        Self::new(next, 0, levels)
    }
}

impl Encode for Plan {
    fn encode(&self, out: &mut Vec<u8>) {
        2u16.encode(out);
        self.scale.encode(out);
        VarU64(self.levels.len() as u64).encode(out);
        out.extend_from_slice(&self.levels);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Band {
    family: Family,
    level: u8,
    quota: u32,
    first: u64,
}

impl Band {
    pub fn family(self) -> Family {
        self.family
    }
    pub fn level(self) -> u8 {
        self.level
    }
    pub fn quota(self) -> u32 {
        self.quota
    }
    pub fn first(self) -> u64 {
        self.first
    }
    pub fn factor(self) -> u16 {
        FACTORS[usize::from(self.level)]
    }
    pub fn input_ids(self) -> usize {
        self.family.class.input_ids(self.factor())
    }
    pub fn output_ids(self) -> usize {
        FamilyClass::output_ids(self.factor())
    }
    pub fn decoded_bytes(self) -> usize {
        8192 * usize::from(self.factor())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Schedule {
    bands: Vec<Band>,
    rows: u64,
}

impl Schedule {
    pub fn bands(&self) -> &[Band] {
        &self.bands
    }
    pub fn rows(&self) -> u64 {
        self.rows
    }

    pub fn score_bytes(&self) -> u64 {
        66 + count_bytes(self.rows) as u64 + 9 * self.rows + 1792
    }

    pub fn retrieval_positions(&self) -> u128 {
        self.bands
            .iter()
            .filter(|band| band.family.class == FamilyClass::Retrieval)
            .map(|band| u128::from(band.quota) * band.input_ids() as u128)
            .sum()
    }

    pub fn job(&self, seed: Hash, position: u64) -> Result<GenerationKey, Error> {
        #[cfg(test)]
        JOB_EXPANSIONS.with(|count| count.set(count.get() + 1));
        if !(DRAW_ROWS as u64..self.rows).contains(&position) {
            return Err(Error::InvalidValue("generated position"));
        }
        let band = self.bands[self.bands.partition_point(|band| band.first <= position) - 1];
        Ok(GenerationKey {
            generator: band.family.generator,
            seed,
            family: band.family.id,
            level: band.level,
            ordinal: u32::try_from(position - band.first).map_err(|_| Error::LengthOverflow)?,
        })
    }
}

/// Draw 2 reuses the fully validated policy-0 base row encoding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutcomeDraw {
    pub base: DrawReceipt,
    pub plan: Plan,
}

impl OutcomeDraw {
    pub const MAX_WIRE_BYTES: usize =
        DRAW_BYTES + 6 + count_bytes(MAX_FAMILIES as u64) + MAX_FAMILIES;

    /// The transport can check the encoded count's width before resolving the roster.
    pub fn possible_wire_length(length: u64) -> bool {
        (1..=count_bytes(MAX_FAMILIES as u64)).any(|count_width| {
            length
                .checked_sub((DRAW_BYTES + 6 + count_width) as u64)
                .is_some_and(|count| {
                    (INITIAL_FAMILIES..=MAX_FAMILIES as u64).contains(&count)
                        && count_bytes(count) == count_width
                })
        })
    }

    pub fn decode_exact(raw: &[u8], registry: &Registry) -> Result<Self, Error> {
        registry.require_active()?;
        if raw.len() != DRAW_BYTES + Plan::wire_bytes(registry) {
            return Err(Error::InvalidValue("outcome Draw length"));
        }
        let mut reader = Reader::new(raw);
        require_version(&mut reader, 2)?;
        let seed = Hash::decode(&mut reader)?;
        let pool = Hash::decode(&mut reader)?;
        let plan = Plan::read(&mut reader, registry)?;
        let rows = decode_draw_rows(&mut reader)?;
        if reader.remaining() != 0 {
            return Err(Error::TrailingBytes(reader.remaining()));
        }
        Ok(Self {
            base: DrawReceipt { seed, pool, rows },
            plan,
        })
    }

    pub fn verify(&self, base: &DrawReceipt, frozen: &Plan) -> Result<(), Error> {
        if &self.base != base || &self.plan != frozen {
            return Err(Error::InvalidValue("outcome draw binding"));
        }
        Ok(())
    }

    pub fn hash(&self) -> Hash {
        hash_object(HashContext::ExamItems, self)
    }
}

impl Encode for OutcomeDraw {
    fn encode(&self, out: &mut Vec<u8>) {
        2u16.encode(out);
        self.base.seed.encode(out);
        self.base.pool.encode(out);
        self.plan.encode(out);
        self.base.rows.encode(out);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GenerationKey {
    pub generator: u16,
    pub seed: Hash,
    pub family: u64,
    pub level: u8,
    pub ordinal: u32,
}

impl GenerationKey {
    pub fn pick(self, stream: u8, index: u32, n: u64) -> Result<u32, Error> {
        nacre_codec::exam::pick(self.word(stream, index)?, n)
    }

    pub fn word(self, stream: u8, index: u32) -> Result<Hash, Error> {
        if usize::from(self.level) >= FACTORS.len() {
            return Err(Error::InvalidValue("outcome generation level"));
        }
        let mut raw = Vec::with_capacity(52);
        self.generator.encode(&mut raw);
        self.seed.encode(&mut raw);
        self.family.encode(&mut raw);
        self.level.encode(&mut raw);
        self.ordinal.encode(&mut raw);
        stream.encode(&mut raw);
        index.encode(&mut raw);
        Ok(nacre_codec::h(HashContext::ExamGenerate, &raw))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FamilyNotImplemented {
    pub id: u64,
    pub generator: u16,
}

impl std::fmt::Display for FamilyNotImplemented {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "outcome family {} generator {} not implemented",
            self.id, self.generator
        )
    }
}

impl std::error::Error for FamilyNotImplemented {}

/// Dispatch to the registered formal generator once a builder is available.
pub fn generate(key: GenerationKey) -> Result<Vec<u32>, FamilyNotImplemented> {
    Err(FamilyNotImplemented {
        id: key.family,
        generator: key.generator,
    })
}

/// A registered checker reconstructs the job and consumes the complete output history.
pub fn check(key: GenerationKey, _history: &[u32]) -> Result<bool, FamilyNotImplemented> {
    Err(FamilyNotImplemented {
        id: key.family,
        generator: key.generator,
    })
}

/// 10 requires this report binding and a one-to-one unit conversion for
/// enablement and changes to an active roster.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExamBridge {
    pub prior: Hash,
    pub pool: Hash,
    pub evidence: Hash,
}

impl Encode for ExamBridge {
    fn encode(&self, out: &mut Vec<u8>) {
        1u16.encode(out);
        self.prior.encode(out);
        self.pool.encode(out);
        self.evidence.encode(out);
        [1u8, 1].encode(out);
    }
}

impl Decode for ExamBridge {
    const MIN_ENCODED_LEN: usize = 100;
    const MAX_ENCODED_LEN: usize = 100;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        require_version(reader, 1)?;
        let bridge = Self {
            prior: Hash::decode(reader)?,
            pool: Hash::decode(reader)?,
            evidence: Hash::decode(reader)?,
        };
        if <[u8; 2]>::decode(reader)? != [1, 1] {
            return Err(Error::InvalidValue("outcome bridge conversion"));
        }
        Ok(bridge)
    }
}

impl ExamBridge {
    pub fn hash(&self) -> Hash {
        hash_object(HashContext::ExamBridge, self)
    }
}
