//! 04 edit wire format, declaration reservations and atomic application.
#![forbid(unsafe_code)]

mod declaration;
mod float;
mod operation;
mod prefix;
mod recipe;
mod wire;

pub use declaration::*;
pub use nacre_store::{Binding, BudgetLimits, Charge, Hash, Region, Span};
pub use operation::*;
pub use prefix::*;
pub use recipe::*;

pub const VERSION: u16 = 2;
/// Historical selector retained by the earlier fixture API.
pub const EDIT_DEFINITION: u16 = 5;
pub const D21D_EDIT_DEFINITION: u16 = 7;

/// Effective 06 exponents for model resources. The caller supplies the
/// independently derived score budget and slot count in `Limits`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeliveryExponents {
    pub data: u64,
    pub positions: u64,
    pub registration: u64,
}

/// The 04 limits used by this crate and the associated 06 reservation and block
/// limits. Populate these from the effective rules of the trial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub payload_bytes: u128,
    pub operations: u128,
    pub uses: u128,
    pub declaration_bytes: u128,
    pub cells: u128,
    pub values: u128,
    pub rank: u128,
    pub products: u128,
    pub structural_cells: u128,
    pub recipe_bytes: u128,
    pub probes: u128,
    pub data: u128,
    pub requests: u128,
    pub text_bytes: u128,
    pub locator_bytes: u128,
    pub config_bytes: u128,
    pub settings_bytes: u128,
    pub ref_bytes: u128,
    pub cells_per_tick: u128,
    /// 04 GrowthCells and GrowthCellsPerTick, the growth charge rate.
    pub growth: GrowthRate,
    pub chunks: BudgetLimits,
    pub winners: u128,
    pub declared_uses: u128,
    pub edits: u128,
    pub block_payload_bytes: u128,
    pub block_products: u128,
    /// 06 work ceiling.
    pub score_budget: u128,
    /// The 06 historical service maximum, also used by 10 §4. Use the
    /// frozen anchor for registration and the opening parent for landing.
    pub historical_job_work: u128,
}

impl Default for Limits {
    fn default() -> Self {
        let payload_unit = 4_294_967_296;
        let product_unit = 4_294_967_296;
        Self {
            payload_bytes: payload_unit,
            operations: 65_536,
            uses: 131_072,
            declaration_bytes: 8_388_608,
            cells: 1_073_741_824,
            values: payload_unit / 4,
            rank: 64,
            products: product_unit,
            structural_cells: 2_147_483_648,
            recipe_bytes: 65_536,
            probes: 64,
            data: 128,
            requests: 256,
            text_bytes: 256,
            locator_bytes: 1024,
            config_bytes: 4096,
            settings_bytes: 16_384,
            ref_bytes: 1_073_741_824,
            cells_per_tick: 1281,
            growth: GrowthRate::default(),
            chunks: BudgetLimits::default(),
            winners: 8,
            declared_uses: 262_144,
            edits: 1,
            block_payload_bytes: payload_unit,
            block_products: product_unit,
            score_budget: 720_000_000_000_000,
            historical_job_work: 0,
        }
    }
}

impl Limits {
    /// Initial production limits of the original rule table. Live callers use the effective rule
    /// table and supply the protected historical job reservation.
    pub fn production() -> Self {
        Self::default()
    }

    /// Historical uniform scaling of the configured limits.
    pub fn scale_resources(mut self, exponent: u64) -> Self {
        for value in [
            &mut self.payload_bytes,
            &mut self.operations,
            &mut self.uses,
            &mut self.declaration_bytes,
            &mut self.cells,
            &mut self.values,
            &mut self.rank,
            &mut self.products,
            &mut self.structural_cells,
            &mut self.chunks.positions,
            &mut self.chunks.bytes,
            &mut self.winners,
            &mut self.declared_uses,
            &mut self.block_payload_bytes,
            &mut self.block_products,
        ] {
            *value = scale(*value, exponent);
        }
        self
    }

    /// Scale the 04 and 06 coefficients for a frozen anchor or landing.
    /// Supply PayloadUnit and ProductUnit in the two block coefficient
    /// fields. Per-payload and per-Op aliases use those same limits.
    /// Saturation preserves comparisons with representable u128 charges.
    pub fn scale_delivery(mut self, exponents: DeliveryExponents) -> Self {
        // Divide the mathematical limit before saturation. PayloadUnit is
        // divisible by four under 06.
        self.values = scale(self.block_payload_bytes / 4, exponents.data);
        self.block_payload_bytes = scale(self.block_payload_bytes, exponents.data);
        self.block_products = scale(self.block_products, exponents.data);
        self.payload_bytes = self.block_payload_bytes;
        self.products = self.block_products;
        self.cells = scale(self.cells, exponents.data);
        self.rank = scale(self.rank, exponents.data);
        self.structural_cells = scale(self.structural_cells, exponents.data);
        self.chunks =
            BudgetLimits::from_positions(scale(self.chunks.positions, exponents.positions));
        self.operations = scale(self.operations, exponents.registration);
        self.uses = scale(self.uses, exponents.registration);
        self.declaration_bytes = scale(self.declaration_bytes, exponents.registration);
        self.winners = scale(self.winners, exponents.registration);
        self.declared_uses = scale(self.declared_uses, exponents.registration);
        self
    }

    pub fn validate(&self) -> Result<()> {
        // Effective intake limits are derived from capacity by the caller.
        // An allowance can exceed the encodable size of any one object.
        for value in [
            self.payload_bytes,
            self.operations,
            self.uses,
            self.declaration_bytes,
            self.cells,
            self.values,
            self.rank,
            self.products,
            self.structural_cells,
            self.chunks.positions,
            self.chunks.bytes,
            self.winners,
            self.declared_uses,
            self.edits,
            self.block_payload_bytes,
            self.block_products,
            self.score_budget,
        ] {
            if value == 0 {
                return Err(Error::Invalid("zero intake allowance"));
            }
        }
        for (value, min, max) in [
            (self.recipe_bytes, 1024, 262_144),
            (self.probes, 1, 256),
            (self.data, 1, 1024),
            (self.requests, 1, 1024),
            (self.text_bytes, 1, 1024),
            (self.locator_bytes, 1, 4096),
            (self.config_bytes, 1, 16_384),
            (self.settings_bytes, 1, 65_536),
            (self.ref_bytes, 1, 1 << 32),
            (self.cells_per_tick, 1, 1 << 32),
        ] {
            if !(min..=max).contains(&value) {
                return Err(Error::Invalid("rule parameter range"));
            }
        }
        // The two fixed 04 growth rows, or rules that predate them.
        if self.growth != GrowthRate::NONE && self.growth != GrowthRate::default() {
            return Err(Error::Invalid("rule parameter range"));
        }
        Ok(())
    }
}

fn scale(value: u128, exponent: u64) -> u128 {
    if value == 0 {
        return 0;
    }
    u32::try_from(exponent)
        .ok()
        .and_then(|shift| 1u128.checked_shl(shift))
        .and_then(|factor| value.checked_mul(factor))
        .unwrap_or(u128::MAX)
}

#[derive(Debug)]
pub enum Error {
    Invalid(&'static str),
    Limit(&'static str),
    Stale(&'static str),
    Encoding(nacre_codec::Error),
    Io(std::io::Error),
    Store(nacre_store::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(s) => write!(f, "invalid edit: {s}"),
            Self::Limit(s) => write!(f, "edit limit exceeded: {s}"),
            Self::Stale(s) => write!(f, "stale edit: {s}"),
            Self::Encoding(e) => e.fmt(f),
            Self::Io(e) => e.fmt(f),
            Self::Store(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}
impl From<nacre_codec::Error> for Error {
    fn from(e: nacre_codec::Error) -> Self {
        Self::Encoding(e)
    }
}
impl From<nacre_store::Error> for Error {
    fn from(e: nacre_store::Error) -> Self {
        Self::Store(e)
    }
}
pub type Result<T> = std::result::Result<T, Error>;

fn add(a: u128, b: u128) -> Result<u128> {
    a.checked_add(b).ok_or(Error::Limit("sum"))
}
fn mul(a: u128, b: u128) -> Result<u128> {
    a.checked_mul(b).ok_or(Error::Limit("product"))
}
fn host(n: u128) -> Result<usize> {
    usize::try_from(n).map_err(|_| Error::Limit("host index"))
}
fn bound(value: u128, max: u128, field: &'static str) -> Result<()> {
    if value > max {
        return Err(Error::Limit(field));
    }
    Ok(())
}

fn finite(bits: u32) -> Result<()> {
    if bits & 0x7fff_ffff >= 0x7f80_0000 {
        return Err(Error::Invalid("nonfinite binary32"));
    }
    Ok(())
}
fn weight(bits: u32) -> Result<()> {
    if bits & 0x7fff_ffff > 0x4180_0000 {
        return Err(Error::Invalid("weight outside scorer domain"));
    }
    Ok(())
}
