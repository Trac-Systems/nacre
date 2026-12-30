//! Delivery observations and branch-local capacity.

use std::{
    borrow::Borrow,
    collections::{BTreeMap, BTreeSet, VecDeque},
};

const ARITHMETIC: nacre_codec::Error = nacre_codec::Error::InvalidValue("capacity arithmetic");
use nacre_codec::Error;

pub const FULL_POINTS: u64 = 1 << 32;
pub const POSITION_COST: u128 = 1 << 30;
pub const MANDATORY_LOSS_POSITIONS: u128 = 940 * 160 + 60 * 2048;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Exponents {
    pub score: u64,
    pub data: u64,
    pub positions: u64,
    pub registration: u64,
}

impl Exponents {
    pub fn landing(self, anchor: Self) -> Self {
        Self {
            score: self.score.min(anchor.score),
            data: self.data.min(anchor.data),
            positions: self.positions.min(anchor.positions),
            registration: self.registration.min(anchor.registration),
        }
    }
}

/// A mathematical coefficient times 2^exponent. A bound wider than u128
/// admits every representable u128 charge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScaledLimit {
    pub coefficient: u128,
    pub exponent: u64,
}

impl ScaledLimit {
    pub const fn new(coefficient: u128, exponent: u64) -> Self {
        Self {
            coefficient,
            exponent,
        }
    }

    pub fn charge_limit(self) -> u128 {
        if self.coefficient == 0 {
            return 0;
        }
        let Ok(shift) = u32::try_from(self.exponent) else {
            return u128::MAX;
        };
        1u128
            .checked_shl(shift)
            .and_then(|power| self.coefficient.checked_mul(power))
            .unwrap_or(u128::MAX)
    }

    pub fn allows(self, charge: u128) -> bool {
        charge <= self.charge_limit()
    }
}

// Long division with a bounded quotient and a remainder smaller than divisor.
pub(crate) fn scaled_ratio(numerator: u128, divisor: u128, exponent: u64, cap: u128) -> u128 {
    let mut quotient = numerator / divisor;
    if numerator == 0 || quotient >= cap {
        return quotient.min(cap);
    }
    let mut remainder = numerator % divisor;
    for _ in 0..exponent {
        let complement = divisor - remainder;
        let bit = remainder >= complement;
        remainder = if bit {
            remainder - complement
        } else {
            remainder + remainder
        };
        quotient = quotient * 2 + u128::from(bit);
        if quotient >= cap {
            return cap;
        }
    }
    quotient
}

fn points(numerator: u128, unit: u128, exponent: u64) -> u64 {
    let cap = u128::from(FULL_POINTS);
    let value = if exponent < 32 {
        scaled_ratio(numerator, unit, 32 - exponent, cap)
    } else {
        let shift = (exponent - 32).min(128) as u32;
        (numerator / unit).checked_shr(shift).unwrap_or(0).min(cap)
    };
    value as u64
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ParentDelivery {
    /// p(P), including 8 A(P) under the founding rules.
    pub panel: u128,
    pub service: u128,
    pub coefficients: u128,
    /// A(P), one permanent-test job under the founding rules, else zero.
    pub test: u128,
    /// B through P, the largest L+A over installed and accepted intermediate
    /// endpoints since genesis under the founding rules, else zero.
    pub job: u128,
}

impl ParentDelivery {
    /// The parent's endpoint price for every slot, keep and budget term.
    pub fn price(&self) -> PanelPrice {
        PanelPrice {
            panel: self.panel,
            test: self.test,
            single: 0,
        }
    }

    /// V and B at P, with V the given service price.
    pub fn maxima(&self, service: u128) -> Maxima {
        Maxima {
            service,
            job: self.job,
        }
    }

    /// [`priced_envelope`] at this parent with V the given service price.
    pub fn envelope(
        &self,
        unit: u128,
        live: Exponents,
        effective: Exponents,
        service: u128,
        promised: u128,
    ) -> Result<ScoreEnvelope, Error> {
        priced_envelope(
            unit,
            live,
            effective,
            self.price(),
            self.maxima(service),
            promised,
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScoreDeliveryTerms {
    pub recovery: bool,
    pub denominator: ScaledLimit,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Delivery {
    pub score_work: u128,
    pub bytes: u128,
    pub positions: u128,
    pub registrations: u128,
    pub productive_destinations: u128,
    pub productive_bytes: u128,
    pub draw_positions: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapacityParameters {
    pub window: u64,
    pub finality: u64,
    pub up: u64,
    pub down: u64,
    pub score_unit: u128,
    pub payload_unit: u128,
    pub position_unit: u128,
    pub registrations: u128,
    pub operations: u128,
    pub product_unit: u128,
    pub registration_bytes: u128,
    pub body_base: u128,
    pub header_bytes: u128,
}

impl Default for CapacityParameters {
    fn default() -> Self {
        Self {
            window: 144,
            finality: 24,
            up: 8,
            down: 4,
            score_unit: 720_000_000_000_000,
            payload_unit: 1 << 32,
            position_unit: 32_768,
            registrations: 4,
            operations: 65_536,
            product_unit: 1 << 32,
            registration_bytes: 16 << 20,
            body_base: 32 << 20,
            header_bytes: 65_536,
        }
    }
}

impl CapacityParameters {
    pub fn from_table(table: &crate::ParameterTable) -> Self {
        let value = |name| table.required_value(6, name);
        Self {
            window: value("DeliveryWindow") as u64,
            finality: value("Finality") as u64,
            up: value("DeliveryUp") as u64,
            down: value("DeliveryDown") as u64,
            score_unit: value("ScoreUnit"),
            payload_unit: value("PayloadUnit"),
            position_unit: value("PositionUnit"),
            registrations: value("Registrations"),
            operations: table.required_value(4, "Operations"),
            product_unit: value("ProductUnit"),
            registration_bytes: value("RegistrationBytes"),
            body_base: value("BodyBase"),
            header_bytes: value("HeaderBytes"),
        }
    }

    /// Derive the S denominator solely from the checked parent.
    pub fn score_delivery_terms(
        self,
        live: Exponents,
        parent: ParentDelivery,
    ) -> Result<ScoreDeliveryTerms, Error> {
        if self.score_unit == 0 || self.up == 0 {
            return Err(Error::InvalidValue("delivery unit"));
        }
        let base = ScaledLimit::new(self.score_unit, live.score);
        // keep(P) + p(P), with keep including the permanent-test reserve.
        let boundary = sum([
            keep(parent.price(), parent.maxima(parent.service))?,
            parent.panel,
        ])?;
        let recovery = base.charge_limit() < boundary;
        let denominator = if recovery {
            let cap = (2 * u128::from(self.up) * MANDATORY_LOSS_POSITIONS)
                .saturating_mul(parent.coefficients.max(1));
            ScaledLimit::new(base.charge_limit().min(cap), 0)
        } else {
            base
        };
        Ok(ScoreDeliveryTerms {
            recovery,
            denominator,
        })
    }

    /// S, D, P, R in that order. Uses the live parent exponents at the
    /// observation's height, even for an older trial.
    pub fn points(
        self,
        parent: ParentDelivery,
        delivery: Delivery,
        live: Exponents,
    ) -> Result<[u64; 4], Error> {
        if [
            self.score_unit,
            self.payload_unit,
            self.position_unit,
            self.registrations,
            self.operations,
        ]
        .contains(&0)
        {
            return Err(Error::InvalidValue("delivery unit"));
        }
        let score = self.score_delivery_terms(live, parent)?.denominator;
        Ok([
            points(delivery.score_work, score.coefficient, score.exponent),
            points(delivery.bytes, self.payload_unit, live.data),
            points(delivery.positions, self.position_unit, live.positions),
            points(
                delivery.registrations,
                self.registrations,
                live.registration,
            )
            .max(points(
                delivery.productive_destinations,
                self.operations,
                live.registration,
            )),
        ])
    }

    pub fn chunk_limits(self, effective: Exponents) -> nacre_store::BudgetLimits {
        let positions = ScaledLimit::new(self.position_unit, effective.positions).charge_limit();
        nacre_store::BudgetLimits {
            positions,
            bytes: positions.saturating_mul(2 * 262_144),
        }
    }

    pub fn product_limit(self, effective: Exponents) -> ScaledLimit {
        ScaledLimit::new(self.product_unit, effective.data)
    }

    /// The caller selects live S for None or header-only preflight and the
    /// landing S otherwise. Active groups always retain their own frozen R.
    pub fn wire_limits(
        self,
        effective: Exponents,
        active_registration: impl IntoIterator<Item = u64>,
    ) -> WireLimits {
        let body = active_registration.into_iter().fold(
            self.body_base
                .saturating_add(ScaledLimit::new(1 << 20, effective.score).charge_limit()),
            |sum, frozen| {
                sum.saturating_add(ScaledLimit::new(self.registration_bytes, frozen).charge_limit())
            },
        );
        let payload = ScaledLimit::new(self.payload_unit, effective.data).charge_limit();
        WireLimits {
            body,
            payload,
            block: self
                .header_bytes
                .saturating_add(body)
                .saturating_add(payload),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireLimits {
    pub body: u128,
    pub payload: u128,
    pub block: u128,
}

/// An ordinary destination word on the final layout. Use the complete
/// quantizer groups from both delivery snapshots when supplying coefficients.
#[derive(Clone, Copy, Debug)]
pub struct DeliveryWord<'a> {
    pub tensor: &'a str,
    pub chunk: u64,
    pub active_main: bool,
    pub decoded: (i128, i128),
    pub effective: (i128, i128),
}

#[derive(Clone, Copy, Debug)]
pub enum DeliveryValues {
    Replace { values: u128 },
    LowRankAdd { left: u128, right: u128 },
    Copy,
    Zero,
}

impl DeliveryValues {
    pub fn encoded_bytes(self) -> Result<u128, Error> {
        let words = match self {
            Self::Replace { values } => values,
            Self::LowRankAdd { left, right } => sum([left, right, 1])?,
            Self::Copy | Self::Zero => 0,
        };
        words.checked_mul(4).ok_or(ARITHMETIC)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct DeliveryOperation<W> {
    pub values: DeliveryValues,
    pub words: W,
}

#[derive(Clone, Copy, Debug)]
pub struct DeliveryEdit<D> {
    pub quality: i128,
    /// Ordinary destinations in operation order, words in 04 traversal order.
    pub destinations: D,
}

/// A mask is bound to the configuration and effective coefficients of one
/// immutable endpoint. Build a fresh one for the final model and each S endpoint.
pub struct DeliveryMask<'a> {
    config: &'a nacre_model::Config,
    whole_model: bool,
    attention_off: BTreeSet<usize>,
    ffn_off: BTreeSet<usize>,
    router_off: BTreeSet<usize>,
    fixed_router: BTreeSet<usize>,
    networks_off: BTreeSet<String>,
}

impl<'a> DeliveryMask<'a> {
    pub fn new(
        config: &'a nacre_model::Config,
        mut nonzero: impl FnMut(&str) -> Result<bool, Error>,
    ) -> Result<Self, Error> {
        use nacre_model::FeedForward;

        let mut mask = Self {
            config,
            whole_model: false,
            attention_off: BTreeSet::new(),
            ffn_off: BTreeSet::new(),
            router_off: BTreeSet::new(),
            fixed_router: BTreeSet::new(),
            networks_off: BTreeSet::new(),
        };
        for tensor in ["embed_tokens.weight", "norm.weight", "lm_head.weight"] {
            if !nonzero(tensor)? {
                return Ok(mask);
            }
        }
        mask.whole_model = true;
        for (i, layer) in config
            .layers
            .iter()
            .enumerate()
            .filter(|(_, layer)| !layer.bypass)
        {
            let base = format!("layers.{i}.");
            if !nonzero(&format!("{base}input_layernorm.weight"))? {
                mask.attention_off.insert(i);
            }
            if !nonzero(&format!("{base}post_attention_layernorm.weight"))? {
                mask.ffn_off.insert(i);
                continue;
            }
            let mut active_network = |name| -> Result<bool, Error> {
                for part in ["gate", "up", "down"] {
                    if !nonzero(&format!("{name}{part}_proj.weight"))? {
                        mask.networks_off.insert(name);
                        return Ok(false);
                    }
                }
                Ok(true)
            };
            match &layer.feed_forward {
                FeedForward::Dense { .. } => {
                    active_network(format!("{base}mlp."))?;
                }
                FeedForward::Moe { slots, .. } => {
                    active_network(format!("{base}mlp.shared_experts."))?;
                    if slots.iter().filter(|slot| slot.enabled).count()
                        == nacre_model::SELECTED_EXPERTS
                    {
                        mask.fixed_router.insert(i);
                    }
                    let mut any_expert = false;
                    for slot in slots.iter().filter(|slot| slot.enabled) {
                        any_expert |= active_network(format!("{base}mlp.experts.{}.", slot.id))?;
                    }
                    if !any_expert {
                        mask.router_off.insert(i);
                    }
                }
            }
        }
        Ok(mask)
    }

    pub fn for_weights(
        weights: &'a nacre_scorer::weights::QuantizedWeights,
    ) -> Result<Self, Error> {
        Self::new(weights.config(), |name| {
            let blocks = weights
                .blocks(name)
                .map_err(|_| Error::InvalidValue("delivery tensor"))?;
            for block in blocks {
                for (&scale, codes) in block
                    .scales()
                    .iter()
                    .zip(block.codes().chunks_exact(block.key().group_width))
                {
                    for &code in codes {
                        if effective_coefficient(name, &block.key().shape, code, scale)? != 0 {
                            return Ok(true);
                        }
                    }
                }
            }
            Ok(false)
        })
    }

    /// Row is the first logical axis, including the element index of a vector.
    pub fn includes(&self, name: &str, row: usize) -> bool {
        use nacre_model::FeedForward;

        if !self.whole_model {
            return false;
        }
        let Some((layer, role)) = main_layer(name) else {
            return matches!(
                name,
                "embed_tokens.weight" | "norm.weight" | "lm_head.weight"
            );
        };
        let Some(config) = self
            .config
            .layers
            .get(layer)
            .filter(|config| !config.bypass)
        else {
            return false;
        };
        let attention_off = self.attention_off.contains(&layer);
        let ffn_off = self.ffn_off.contains(&layer);
        if role.starts_with("self_attn.") {
            return !attention_off;
        }
        if (role.starts_with("hc_attn_") && attention_off)
            || (role.starts_with("hc_ffn_") && ffn_off)
        {
            return row >= if role.ends_with("_scale") { 2 } else { 8 };
        }
        if !role.starts_with("mlp.") {
            return true;
        }
        if ffn_off {
            return false;
        }
        if let FeedForward::Moe { slots, .. } = &config.feed_forward {
            if role.starts_with("mlp.gate.") {
                return !self.router_off.contains(&layer)
                    && slots.get(row).is_some_and(|slot| slot.enabled)
                    && (role == "mlp.gate.weight" || !self.fixed_router.contains(&layer));
            }
            if let Some(slot) = expert_slot(role)
                && !slots
                    .binary_search_by_key(&slot, |slot| slot.id)
                    .is_ok_and(|i| slots[i].enabled)
            {
                return false;
            }
        }
        name.rsplit_once('.')
            .and_then(|(prefix, _)| prefix.rsplit_once('.'))
            .is_none_or(|(prefix, _)| !self.networks_off.contains(&format!("{prefix}.")))
    }

    /// Sum masked checked counts supplied in tensor/row order by the scorer.
    /// Enabled inactive experts still occupy positions in the smallest eight.
    pub fn scoring_coefficients<'b>(
        &self,
        rows: impl IntoIterator<Item = (&'b str, usize, u128)>,
    ) -> Result<u128, Error> {
        self.scoring_coefficients_from(|record| {
            rows.into_iter()
                .try_for_each(|(name, row, count)| record(name, row, count))
        })
    }

    pub fn scoring_coefficients_from<E: From<Error>>(
        &self,
        visit: impl FnOnce(&mut dyn FnMut(&str, usize, u128) -> Result<(), E>) -> Result<(), E>,
    ) -> Result<u128, E> {
        use nacre_model::{FeedForward, SELECTED_EXPERTS};

        let mut common = 0u128;
        let mut experts = BTreeMap::<_, u128>::new();
        visit(&mut |name, row, count| {
            if count == 0 || name == "embed_tokens.weight" || !self.includes(name, row) {
                return Ok(());
            }
            let owner =
                main_layer(name).and_then(|(layer, role)| Some((layer, expert_slot(role)?)));
            let value = match owner {
                Some(owner) => experts.entry(owner).or_default(),
                None => &mut common,
            };
            *value = value.checked_add(count).ok_or(ARITHMETIC)?;
            Ok(())
        })?;
        for (layer, config) in self
            .config
            .layers
            .iter()
            .enumerate()
            .filter(|(_, config)| !config.bypass)
        {
            if let FeedForward::Moe { slots, .. } = &config.feed_forward {
                let mut counts: Vec<_> = slots
                    .iter()
                    .filter(|slot| slot.enabled)
                    .map(|slot| experts.get(&(layer, slot.id)).copied().unwrap_or(0))
                    .collect();
                counts.sort_unstable();
                common = sum(counts.into_iter().take(SELECTED_EXPERTS).chain([common]))?;
            }
        }
        Ok(common)
    }
}

fn main_layer(name: &str) -> Option<(usize, &str)> {
    let (layer, role) = name.strip_prefix("layers.")?.split_once('.')?;
    Some((layer.parse().ok()?, role))
}

fn expert_slot(role: &str) -> Option<u32> {
    role.strip_prefix("mlp.experts.")?
        .split_once('.')?
        .0
        .parse()
        .ok()
}

pub fn effective_coefficient(
    name: &str,
    shape: &[usize],
    code: i8,
    scale: u32,
) -> Result<i128, Error> {
    if shape.len() == 1
        || name == "embed_tokens.weight"
        || name.ends_with(".index_kpool_compress_ape")
    {
        return nacre_scorer::weights::direct_read(code, scale)
            .map(i128::from)
            .map_err(|_| Error::InvalidValue("delivery coefficient"));
    }
    Ok(i128::from(code) * i128::from(scale))
}

/// Count nonzero coefficients for a routed feed-forward. Supply only enabled
/// experts and the already counted active shared network and router rows.
pub fn routed_coefficients(
    mut enabled_experts: Vec<u128>,
    shared: u128,
    router: u128,
) -> Result<u128, Error> {
    enabled_experts.sort_unstable();
    sum(enabled_experts.into_iter().take(8).chain([shared, router]))
}

/// Stream observations for an already checked regular accepted sequence.
/// Endpoints carry counts from the corresponding masks. Supply each checked
/// ordinary destination once. Chapter 04 excludes overlapping writes in the
/// sequence, and the maps preserve disjointness.
pub fn useful_delivery<'a, D, W, V>(
    regular_timely: bool,
    draw_positions: u128,
    endpoint_coefficients: &[u128],
    edits: impl IntoIterator<Item = DeliveryEdit<D>>,
) -> Result<Delivery, Error>
where
    D: IntoIterator<Item = DeliveryOperation<W>>,
    W: IntoIterator<Item = V>,
    V: Borrow<DeliveryWord<'a>>,
{
    useful_delivery_footprints(
        regular_timely,
        draw_positions,
        endpoint_coefficients,
        edits.into_iter().map(|edit| DeliveryEdit {
            quality: edit.quality,
            destinations: edit.destinations.into_iter().map(|destination| {
                let mut productive_words = 0u128;
                let mut positions = Vec::new();
                for word in destination.words {
                    let word = word.borrow();
                    if word.active_main
                        && word.decoded.0 != word.decoded.1
                        && word.effective.0 != word.effective.1
                    {
                        productive_words = productive_words.checked_add(1).ok_or(ARITHMETIC)?;
                        let address = (word.tensor, word.chunk);
                        if positions.last() != Some(&address) {
                            positions.push(address);
                        }
                    }
                }
                Ok(DeliveryFootprint {
                    values: destination.values,
                    productive_words,
                    positions,
                })
            }),
        }),
    )
}

/// Aggregate one operation's verified productive words without retaining
/// individual coefficients or decoded words across physical fields.
pub struct DeliveryFootprint<'a> {
    pub values: DeliveryValues,
    pub productive_words: u128,
    pub positions: Vec<(&'a str, u64)>,
}

impl DeliveryFootprint<'_> {
    pub fn effective_bytes(&self) -> Result<u128, Error> {
        self.productive_words.checked_mul(4).ok_or(ARITHMETIC)
    }
}

pub fn useful_delivery_footprints<'a, D>(
    regular_timely: bool,
    draw_positions: u128,
    endpoint_coefficients: &[u128],
    edits: impl IntoIterator<Item = DeliveryEdit<D>>,
) -> Result<Delivery, Error>
where
    D: IntoIterator<Item = Result<DeliveryFootprint<'a>, Error>>,
{
    if !regular_timely {
        return Ok(Delivery::default());
    }
    let mut edits = edits.into_iter().peekable();
    if edits.peek().is_none() {
        return Ok(Delivery::default());
    }
    let mut endpoints = endpoint_coefficients.iter().copied();
    let mut before = endpoints
        .next()
        .ok_or(Error::InvalidValue("delivery endpoints"))?;
    let mut coefficients = 0u128;
    let mut previous_qualifies = false;
    let mut bytes = 0u128;
    let mut gross_bytes = 0u128;
    let mut qualifying = false;
    let mut positions = BTreeSet::new();
    let mut destinations = BTreeSet::new();
    let mut registrations = 0;
    for edit in edits {
        let after = endpoints
            .next()
            .ok_or(Error::InvalidValue("delivery endpoints"))?;
        if edit.quality <= 0 {
            previous_qualifies = false;
            before = after;
            continue;
        }
        if !previous_qualifies {
            coefficients = coefficients.checked_add(before).ok_or(ARITHMETIC)?;
        }
        coefficients = coefficients.checked_add(after).ok_or(ARITHMETIC)?;
        previous_qualifies = true;
        qualifying = true;
        before = after;

        let mut contributed = false;
        for destination in edit.destinations {
            let destination = destination?;
            let productive_bytes = destination.effective_bytes()?;
            if let Some(&first) = destination.positions.first() {
                destinations.insert(first);
                positions.extend(destination.positions);
                contributed = true;
            }
            gross_bytes = gross_bytes
                .checked_add(productive_bytes)
                .ok_or(ARITHMETIC)?;
            bytes = bytes
                .checked_add(productive_bytes.min(destination.values.encoded_bytes()?))
                .ok_or(ARITHMETIC)?;
        }
        registrations += u128::from(contributed);
    }
    if endpoints.next().is_some() {
        return Err(Error::InvalidValue("delivery endpoints"));
    }
    Ok(Delivery {
        score_work: coefficients.checked_mul(draw_positions).ok_or(ARITHMETIC)?,
        bytes,
        positions: positions.len() as u128,
        registrations,
        productive_destinations: destinations.len() as u128,
        productive_bytes: gross_bytes,
        draw_positions: if qualifying { draw_positions } else { 0 },
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapacityController {
    parameters: CapacityParameters,
    height: u64,
    exponents: Exponents,
    pending: VecDeque<[u64; 4]>,
    totals: [u128; 4],
}

/// Journal with the checked block; apply in reverse order on branch rollback.
#[derive(Debug)]
#[must_use]
pub struct CapacityUndo {
    height: u64,
    exponents: Exponents,
    matured: Option<[u64; 4]>,
    totals: [u128; 4],
}

impl CapacityController {
    pub fn new(parameters: CapacityParameters) -> Result<Self, Error> {
        if parameters.down == 0
            || parameters.down >= parameters.up
            || parameters.up > parameters.window
        {
            return Err(Error::InvalidValue("delivery window"));
        }
        Ok(Self {
            parameters,
            height: 0,
            exponents: Exponents::default(),
            pending: VecDeque::new(),
            totals: [0; 4],
        })
    }

    pub fn capacity_bytes(&self) -> u128 {
        self.pending.capacity() as u128 * size_of::<[u64; 4]>() as u128
    }

    pub fn exponents(&self) -> Exponents {
        self.exponents
    }

    pub fn check_height(
        &mut self,
        parent: ParentDelivery,
        height: u64,
        delivery: Delivery,
    ) -> Result<CapacityUndo, Error> {
        if self.height.checked_add(1) != Some(height) {
            return Err(Error::InvalidValue("delivery height"));
        }
        let observation = self.parameters.points(parent, delivery, self.exponents)?;
        let mut totals = self.totals;
        let mut exponents = self.exponents;
        let mut matured = None;
        if let Some(t) = height
            .checked_sub(self.parameters.finality)
            .filter(|&t| t != 0)
        {
            let points = self.pending.front().copied().unwrap_or(observation);
            matured = Some(points);
            for (total, points) in totals.iter_mut().zip(points) {
                *total += u128::from(points);
            }
            if t % self.parameters.window == 0 {
                for (exponent, total) in [
                    &mut exponents.score,
                    &mut exponents.data,
                    &mut exponents.positions,
                    &mut exponents.registration,
                ]
                .into_iter()
                .zip(totals)
                {
                    let unit = u128::from(FULL_POINTS);
                    if total >= u128::from(self.parameters.up) * unit {
                        *exponent = exponent.checked_add(1).ok_or(ARITHMETIC)?;
                    } else if total < u128::from(self.parameters.down) * unit {
                        *exponent = exponent.saturating_sub(1);
                    }
                }
                totals = [0; 4];
            }
        }

        let undo = CapacityUndo {
            height,
            exponents: self.exponents,
            matured,
            totals: self.totals,
        };
        self.pending.push_back(observation);
        if matured.is_some() {
            self.pending.pop_front();
        }
        self.height = height;
        self.totals = totals;
        self.exponents = exponents;
        Ok(undo)
    }

    pub fn undo(&mut self, undo: CapacityUndo) -> Result<(), Error> {
        if self.height != undo.height {
            return Err(Error::InvalidValue("delivery undo height"));
        }
        if self.parameters.finality != 0 {
            self.pending.pop_back();
            if let Some(points) = undo.matured {
                self.pending.push_front(points);
            }
        }
        self.height -= 1;
        self.exponents = undo.exponents;
        self.totals = undo.totals;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScoreEnvelope {
    pub live: u128,
    pub landing: u128,
    /// The largest count expressible on the wire, capped by the slot rule.
    pub slots: u64,
    /// B at the parent for the standalone 3B' forward term, else zero.
    pub standalone: u128,
}

/// The scoring price of one endpoint layout X. Every slot, keep, budget,
/// forward, post-decay and migration term derives from it, so registration,
/// landing, recovery and activation price an endpoint identically.
/// Without the founding rules the test and standalone terms are zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PanelPrice {
    /// p(X), the worst stored panel including L, plus 8 A(X) when founding.
    pub panel: u128,
    /// A(X), one permanent-test job.
    pub test: u128,
    /// L(X) + A(X), one cold standalone safety job.
    pub single: u128,
}

/// Uncovered permanent tests reserved per growing endpoint.
pub const TEST_RESERVE: u128 = 4;

impl PanelPrice {
    /// A price without permanent tests or standalone jobs.
    pub const fn plain(panel: u128) -> Self {
        Self {
            panel,
            test: 0,
            single: 0,
        }
    }

    /// A(X) times `count` uncovered tests.
    pub fn tests(self, count: u128) -> Result<u128, Error> {
        self.test.checked_mul(count).ok_or(ARITHMETIC)
    }

    /// T(X) = p(X) + 4 A(X), the slot price of one endpoint.
    pub fn reserve(self) -> Result<u128, Error> {
        sum([self.panel, self.tests(TEST_RESERVE)?])
    }

    /// 2 p(X) + 4 A(X) + 1073741824, the regular part of a forward sum.
    pub fn forward_regular(self) -> Result<u128, Error> {
        sum([self.panel, self.reserve()?, POSITION_COST])
    }

    /// The full forward price of X with V' = max(V, L(X) + J_X(32767)):
    /// `2 p(X) + 4 A(X) + 1073741824 + V'`.
    pub fn forward(self, historical_service: u128, service: u128) -> Result<u128, Error> {
        sum([self.forward_regular()?, historical_service.max(service)])
    }
}

/// The endpoint price of layout X that every slot, budget, forward,
/// post-decay and migration check uses: p(X) and, under the founding rules
/// (`safety`), A(X) for the permanent-test reserve and L(X)+A(X) for the
/// standalone job. Local previews use it too, so they price as landing.
pub fn endpoint_price(config: &nacre_model::Config, safety: bool) -> Result<PanelPrice, Error> {
    if safety {
        SafetyPrice::of(config, 0)?.price()
    } else {
        config
            .worst_panel_work()
            .map(PanelPrice::plain)
            .map_err(|_| Error::InvalidValue("worst panel"))
    }
}

/// The parent terms of a growing-prefix forward check beyond the edit
/// limits: whether the founding endpoint price applies and B at the parent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ForwardTerms {
    pub safety: bool,
    /// B at the parent under the founding rules, else zero.
    pub standalone: u128,
}

/// The forward check of one resulting prefix X: its endpoint price, its
/// service job L(X)+J_X(32767) and the enlarged maxima V' and B'.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForwardCheck {
    pub price: PanelPrice,
    pub service: u128,
    pub reached: Maxima,
}

impl ForwardTerms {
    /// [`check_forward_price`] of X within `ceiling` from V at the parent and
    /// this B, on the same endpoint price as registration and landing.
    pub fn check(
        self,
        ceiling: u128,
        config: &nacre_model::Config,
        historical_service: u128,
    ) -> Result<ForwardCheck, Error> {
        let price = endpoint_price(config, self.safety)?;
        let service = config
            .service_work()
            .map_err(|_| Error::InvalidValue("service work"))?;
        let maxima = Maxima {
            service: historical_service,
            job: self.standalone,
        };
        let reached = check_forward_price(ceiling, price, service, maxima)?;
        Ok(ForwardCheck {
            price,
            service,
            reached,
        })
    }
}

/// `keep(P) = 2 p(P) + 4 A(P) + 1073741824 + V`.
pub fn keep(parent: PanelPrice, maxima: Maxima) -> Result<u128, Error> {
    parent.forward(maxima.service, 0)
}

/// `budget(x,P) = max(ScoreUnit × x, keep(P), promised(P), 3 B)`.
pub fn budget(
    unit: u128,
    exponent: u64,
    parent: PanelPrice,
    maxima: Maxima,
    promised: u128,
) -> Result<u128, Error> {
    let triple = maxima.job.checked_mul(3).ok_or(ARITHMETIC)?;
    Ok(ScaledLimit::new(unit, exponent)
        .charge_limit()
        .max(keep(parent, maxima)?)
        .max(promised)
        .max(triple))
}

/// The forward checks of one resulting growing prefix X within `ceiling`:
/// `2p(X)+4A(X)+1073741824+V' ≤ ceiling` and a standalone `3B' ≤ ceiling`
/// with V'=max(V,L(X)+J_X(32767)) and B'=max(B,L(X)+A(X)). Returns the
/// enlarged maxima.
pub fn check_forward_price(
    ceiling: u128,
    x: PanelPrice,
    service: u128,
    maxima: Maxima,
) -> Result<Maxima, Error> {
    let reached = Maxima {
        service: maxima.service.max(service),
        job: maxima.job.max(x.single),
    };
    let triple = reached.job.checked_mul(3).ok_or(ARITHMETIC)?;
    if x.forward(reached.service, 0)? > ceiling || triple > ceiling {
        return Err(Error::InvalidValue("forward capacity"));
    }
    Ok(reached)
}

/// Score limits at parent P without permanent tests or standalone jobs.
pub fn score_envelope(
    unit: u128,
    live: Exponents,
    effective: Exponents,
    panel: u128,
    service: u128,
    promised: u128,
) -> Result<ScoreEnvelope, Error> {
    priced_envelope(
        unit,
        live,
        effective,
        PanelPrice::plain(panel),
        Maxima { service, job: 0 },
        promised,
    )
}

/// Score limits at parent P with every reserve the rule names: ScoreBudget
/// = budget(u_S,P), the landing ceiling budget(x_S,P) and slots on
/// T(P) = p(P) + 4 A(P).
pub fn priced_envelope(
    unit: u128,
    live: Exponents,
    effective: Exponents,
    parent: PanelPrice,
    maxima: Maxima,
    promised: u128,
) -> Result<ScoreEnvelope, Error> {
    if parent.panel == 0 || unit == 0 || effective.score > live.score {
        return Err(Error::InvalidValue("score envelope inputs"));
    }
    let base = |e| budget(unit, e, parent, maxima, promised);
    Ok(ScoreEnvelope {
        live: base(live.score)?,
        landing: base(effective.score)?,
        slots: slot_limit(unit, effective.score, parent.reserve()?, None)?,
        standalone: maxima.job,
    })
}

/// 06 slots at x = 2^exponent for one comparison reserve:
/// `min(x, max(1, (ScoreUnit x div work) − 1), (1048576 x) div bytes)`.
/// The subtraction is signed, so a work quotient below two still leaves one
/// slot, while the byte term alone can give zero. Policy 0 has no byte term.
/// Every term is evaluated mathematically and the result saturates at u64.
pub fn slot_limit(
    unit: u128,
    exponent: u64,
    work: u128,
    comparison_bytes: Option<u128>,
) -> Result<u64, Error> {
    if unit == 0 || work == 0 || comparison_bytes == Some(0) {
        return Err(Error::InvalidValue("slot reserve"));
    }
    let cap = u128::from(u64::MAX);
    let multiplier = ScaledLimit::new(1, exponent).charge_limit();
    // One more than the cap keeps max(1, q − 1) exact at the u64 boundary.
    let quotient = scaled_ratio(unit, work, exponent, cap + 1);
    let mut slots = quotient.saturating_sub(1).max(1).min(multiplier).min(cap);
    if let Some(bytes) = comparison_bytes {
        slots = slots.min(scaled_ratio(SLOT_BYTES, bytes, exponent, cap));
    }
    Ok(slots as u64)
}

/// Bytes per score unit in BodyBytes and in the 06 slot byte term.
pub const SLOT_BYTES: u128 = 1 << 20;

/// The forward price of a layout without permanent tests.
pub fn forward_reserve(
    panel: u128,
    historical_service: u128,
    child_service: u128,
) -> Result<u128, Error> {
    PanelPrice::plain(panel).forward(historical_service, child_service)
}

pub fn work_charge(panels: &[u128], positions: u128) -> Result<u128, Error> {
    nacre_scorer::cost::block_cost(panels, positions).map_err(|_| ARITHMETIC)
}

fn sum(values: impl IntoIterator<Item = u128>) -> Result<u128, Error> {
    values.into_iter().try_fold(0u128, |total, value| {
        total.checked_add(value).ok_or(ARITHMETIC)
    })
}

impl ScoreEnvelope {
    /// Check prescribed regular and overall work separately. The auxiliary
    /// charge includes attempted migrations and adjudicated jobs even on revert.
    pub fn check_work(self, regular: u128, auxiliary: u128) -> Result<(), Error> {
        if regular > self.landing || sum([regular, auxiliary])? > self.live {
            return Err(Error::InvalidValue("score budget"));
        }
        Ok(())
    }

    /// [`check_forward_price`] of a resulting growing prefix within the
    /// landing ceiling, with V the historical service and B at the parent.
    pub fn check_forward(
        self,
        child: PanelPrice,
        historical_service: u128,
        child_service: u128,
    ) -> Result<(), Error> {
        self.check_prefix(child, child_service, self.maxima(historical_service))
            .map(|_| ())
    }

    /// V at the parent and B as the envelope records it, the maxima before
    /// the first prefix of a landing.
    pub fn maxima(self, historical_service: u128) -> Maxima {
        Maxima {
            service: historical_service,
            job: self.standalone,
        }
    }

    /// [`check_forward_price`] of one resulting growing prefix within the
    /// landing ceiling from the maxima `reached` by the earlier prefixes.
    /// Returns the enlarged maxima for the next prefix, so a larger earlier
    /// endpoint is retained (16 Capacity, 06 Forward capacity).
    pub fn check_prefix(
        self,
        child: PanelPrice,
        child_service: u128,
        reached: Maxima,
    ) -> Result<Maxima, Error> {
        check_forward_price(self.landing, child, child_service, reached)
    }
}

/// Check the stipulated one-cell representation on the resulting layout at
/// one unit. Remaining declaration, proof, authority and row bounds must be
/// checked by their codecs and the enclosing block preflight.
///
/// `x` is the resulting layout's price and `maxima` the V and B already
/// enlarged by it. Funding is separate: the representation check never
/// applies UnbondedBudget.
pub fn check_after_decay(
    parameters: CapacityParameters,
    x: PanelPrice,
    maxima: Maxima,
    shortest_field_bytes: u128,
    text_bytes: u128,
) -> Result<ScoreEnvelope, Error> {
    let one = Exponents::default();
    let chunks = parameters.chunk_limits(one);
    if chunks.positions < 1
        || sum([shortest_field_bytes, shortest_field_bytes])? > chunks.bytes
        || parameters.payload_unit < 76
        || text_bytes < 4
    {
        return Err(Error::InvalidValue("post-decay edit envelope"));
    }
    let envelope = priced_envelope(parameters.score_unit, one, one, x, maxima, 0)?;
    envelope.check_forward(x, maxima.service, maxima.service)?;
    let minimal = sum([x.panel, x.panel, x.tests(TEST_RESERVE)?, POSITION_COST])?;
    envelope.check_work(minimal, 0)?;
    Ok(envelope)
}

pub fn shortest_editable_field(manifest: &nacre_store::Manifest) -> Result<u128, Error> {
    let mut shortest = None;
    for (ordinal, tensor) in manifest.tensors().iter().enumerate() {
        if tensor.shape().len() != 1 {
            continue;
        }
        let region = nacre_store::Region {
            tensor_id: ordinal as u64,
            slot: None,
            axes: vec![nacre_store::Span { lo: 0, hi: 1 }],
        };
        if region.resolve(manifest).is_ok() {
            let words = tensor
                .geometry()
                .chunk_elements(tensor.chunks().len() - 1)
                .map_err(|_| Error::InvalidValue("editable field geometry"))?;
            let bytes = 4 * words as u128;
            shortest = Some(shortest.map_or(bytes, |previous: u128| previous.min(bytes)));
        }
    }
    shortest.ok_or(Error::InvalidValue("no editable rank-one field"))
}

/// 06's historical service reservation. Prices run from P backward and
/// include genesis whenever it lies within the interval.
pub fn historical_service(parent_height: u64, newest_first: &[u128]) -> Result<u128, Error> {
    let count = parent_height.min(15) as usize + 1;
    newest_first
        .get(..count)
        .and_then(|prices| prices.iter().copied().max())
        .ok_or(Error::InvalidValue("historical service history"))
}

/// The service maximum, or a missing height that leaves the check pending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceWindow {
    Price(u128),
    Pending,
}

/// 06 service(P) over the 16 heights ending at P, or the whole history
/// including genesis if shorter. Read newest first, one entry per height,
/// with None for a height whose layout or rules are not locally available.
/// A short window is malformed. An unavailable height is pending, never zero.
pub fn historical_service_window(
    parent_height: u64,
    newest_first: impl IntoIterator<Item = Option<u128>>,
) -> Result<ServiceWindow, Error> {
    let count = parent_height.min(15) as usize + 1;
    let mut read = 0;
    let mut maximum = Some(0u128);
    for price in newest_first.into_iter().take(count) {
        read += 1;
        maximum = maximum.zip(price).map(|(a, b)| a.max(b));
    }
    if read != count {
        return Err(Error::InvalidValue("historical service history"));
    }
    Ok(maximum.map_or(ServiceWindow::Pending, ServiceWindow::Price))
}

// Founding safety capacity. Here B and V denote historical prices, distinct
// from the base rate and the vocabulary size.

/// One fixed construction or checking term of a safety job.
pub const SAFETY_FIXED_WORK: u128 = 134_217_728;
/// A safety comparison's maximum pair bytes before outer framing.
pub const SAFETY_PAIR_BYTES: u128 = 84_672;
/// Delay and list prefixes per comparison in the slot byte term.
const SAFETY_SLOT_FRAMING: u128 = 56;
/// Input positions of the largest single service job.
pub const SERVICE_POSITIONS: usize = 32_767;
/// The zero-bond single-comparison envelope.
pub const ZERO_BOND_POSITIONS: u128 = 32_768;
pub const ZERO_BOND_RAW_BYTES: u128 = 17_179_869_184;

/// Safety prices on one evaluated layout X.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SafetyPrice {
    /// L, the production load including the manifest.
    pub load: u128,
    /// A(X) = J(256) + 64 (J(320) − J(256)) + 2 × 134217728.
    pub job: u128,
    /// C(X) = J(320) + 2 × 134217728.
    pub check: u128,
    /// p(X), the maximum stored panel including L, plus 8 A(X).
    pub panel: u128,
    /// K = CheckLoad × the 03 packed bytes.
    pub packed_load: u128,
    /// L + J_X(32767), the largest single service job.
    pub service: u128,
}

impl SafetyPrice {
    /// Price a validated layout. A local adapter for the scorer's safety
    /// price, using its exact 03 prefix sums.
    pub fn of(config: &nacre_model::Config, check_load: u128) -> Result<Self, Error> {
        let cost = nacre_scorer::cost::WorkCost::new(config).map_err(|_| ARITHMETIC)?;
        let j = |n| cost.prefix(n).map_err(|_| ARITHMETIC);
        let fixed = 2 * SAFETY_FIXED_WORK;
        let tail = j(320)?.checked_sub(j(256)?).ok_or(ARITHMETIC)?;
        let job = sum([j(256)?, tail.checked_mul(64).ok_or(ARITHMETIC)?, fixed])?;
        let stored = config.worst_panel_work().map_err(|_| ARITHMETIC)?;
        let service = config.service_work().map_err(|_| ARITHMETIC)?;
        let packed = nacre_scorer::cost::packed_bytes(config).map_err(|_| ARITHMETIC)?;
        Ok(Self {
            load: service
                .checked_sub(j(SERVICE_POSITIONS)?)
                .ok_or(ARITHMETIC)?,
            job,
            check: sum([j(320)?, fixed])?,
            panel: sum([stored, job.checked_mul(8).ok_or(ARITHMETIC)?])?,
            packed_load: check_load.checked_mul(packed).ok_or(ARITHMETIC)?,
            service,
        })
    }

    /// The endpoint price every growth and budget check uses.
    pub fn price(&self) -> Result<PanelPrice, Error> {
        Ok(PanelPrice {
            panel: self.panel,
            test: self.job,
            single: self.single()?,
        })
    }

    /// T(X) = p(X) + 4 A(X), the conservative slot price of one endpoint.
    pub fn reserve(&self) -> Result<u128, Error> {
        self.price()?.reserve()
    }

    /// L + A, one single safety job with a cold load.
    pub fn single(&self) -> Result<u128, Error> {
        sum([self.load, self.job])
    }
}

/// The two branch maxima since genesis: V over installed releases and B over
/// installed and accepted intermediate endpoints. Unelected page candidates
/// never enter either maximum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Maxima {
    /// V, the maximum L + J(32767).
    pub service: u128,
    /// B, the maximum L + A.
    pub job: u128,
}

impl Maxima {
    pub fn genesis(price: &SafetyPrice) -> Result<Self, Error> {
        Ok(Self {
            service: price.service,
            job: price.single()?,
        })
    }

    /// V' and B' after reaching X, retaining previously reached larger values.
    pub fn with(self, x: &SafetyPrice) -> Result<Self, Error> {
        Ok(Self {
            service: self.service.max(x.service),
            job: self.job.max(x.single()?),
        })
    }

    /// B' only, for an accepted intermediate endpoint that is not installed.
    pub fn with_intermediate(self, x: &SafetyPrice) -> Result<Self, Error> {
        Ok(Self {
            service: self.service,
            job: self.job.max(x.single()?),
        })
    }
}

/// The founding live, landing and forward limits at one parent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SafetyEnvelope {
    /// ScoreBudget = budget(u_S, P).
    pub live: u128,
    /// budget(x_S, P), the regular landing ceiling.
    pub landing: u128,
    /// keep(P) = 2 p(P) + 4 A(P) + 1073741824 + V.
    pub keep: u128,
    pub slots: u64,
    pub maxima: Maxima,
}

/// `E = 84672 + RevealBytes + 56`, the slot bytes of one safety comparison.
pub fn safety_slot_bytes(reveal_bytes: u128) -> Result<u128, Error> {
    sum([SAFETY_PAIR_BYTES, reveal_bytes, SAFETY_SLOT_FRAMING])
}

/// [`keep`] on a founding layout.
pub fn safety_keep(parent: &SafetyPrice, maxima: Maxima) -> Result<u128, Error> {
    keep(parent.price()?, maxima)
}

/// [`budget`] on a founding layout.
pub fn safety_budget(
    unit: u128,
    exponent: u64,
    parent: &SafetyPrice,
    maxima: Maxima,
    promised: u128,
) -> Result<u128, Error> {
    budget(unit, exponent, parent.price()?, maxima, promised)
}

/// Founding score limits at parent P. `live` are u_i = k_i(P). A landing
/// passes its anchor's exponents for x_i = min(u_i, k_i(A)). At registration
/// preflight P = A. No auxiliary reserve increases slots.
pub fn safety_envelope(
    unit: u128,
    reveal_bytes: u128,
    live: Exponents,
    anchor: Option<Exponents>,
    parent: &SafetyPrice,
    maxima: Maxima,
    promised: u128,
) -> Result<SafetyEnvelope, Error> {
    if unit == 0 {
        return Err(Error::InvalidValue("score envelope inputs"));
    }
    let effective = anchor.map_or(live, |anchor| live.landing(anchor));
    let slots = slot_limit(
        unit,
        effective.score,
        parent.reserve()?,
        Some(safety_slot_bytes(reveal_bytes)?),
    )?;
    Ok(SafetyEnvelope {
        live: safety_budget(unit, live.score, parent, maxima, promised)?,
        landing: safety_budget(unit, effective.score, parent, maxima, promised)?,
        keep: safety_keep(parent, maxima)?,
        slots,
        maxima,
    })
}

/// Actual regular work for n > 0 accepted endpoints: the actual common panels
/// on endpoints 0..n, A(X) per uncovered test on each child X, and
/// 1073741824 per charged position. Zero without a comparison.
pub fn safety_regular_work(
    panels: &[u128],
    uncovered: &[(u128, u64)],
    positions: u128,
) -> Result<u128, Error> {
    if panels.len() < 2 {
        return Ok(0);
    }
    let tails = uncovered.iter().try_fold(0u128, |total, &(job, count)| {
        job.checked_mul(u128::from(count))
            .and_then(|work| total.checked_add(work))
            .ok_or(ARITHMETIC)
    })?;
    sum([
        sum(panels.iter().copied())?,
        tails,
        POSITION_COST.checked_mul(positions).ok_or(ARITHMETIC)?,
    ])
}

impl SafetyEnvelope {
    /// Regular work within budget(x_S, P), and the total with every page,
    /// migration, filing and auxiliary job within ScoreBudget and the smaller
    /// applicable switch ceiling. Each occurrence is counted once.
    pub fn check_work(
        &self,
        regular: u128,
        auxiliary: u128,
        switch_ceiling: Option<u128>,
    ) -> Result<(), Error> {
        let total = sum([regular, auxiliary])?;
        if regular > self.landing
            || total > self.live
            || switch_ceiling.is_some_and(|ceiling| total > ceiling)
        {
            return Err(Error::InvalidValue("score budget"));
        }
        Ok(())
    }

    /// [`check_forward_price`] of a resulting growing prefix X within the
    /// landing ceiling. Returns the enlarged maxima.
    pub fn check_forward(&self, x: &SafetyPrice) -> Result<Maxima, Error> {
        check_forward_price(self.landing, x.price()?, x.service, self.maxima)
    }
}

/// The resulting minimal regular change after decay to one unit: the layout
/// X, the maxima enlarged by X, the 06 minimum field pair, the 76-byte
/// payload, one slot and the forward and standalone sums of
/// [`check_after_decay`]. Funding is separate, so UnbondedBudget applies to
/// an actual zero-bond comparison, never to this representation check.
pub fn check_safety_after_decay(
    parameters: CapacityParameters,
    reveal_bytes: u128,
    x: &SafetyPrice,
    maxima: Maxima,
    shortest_field_bytes: u128,
    text_bytes: u128,
) -> Result<SafetyEnvelope, Error> {
    let maxima = maxima.with(x)?;
    check_after_decay(
        parameters,
        x.price()?,
        maxima,
        shortest_field_bytes,
        text_bytes,
    )?;
    let one = Exponents::default();
    let envelope = safety_envelope(parameters.score_unit, reveal_bytes, one, None, x, maxima, 0)?;
    if envelope.slots < 1 {
        return Err(Error::InvalidValue("post-decay slots"));
    }
    envelope.check_forward(x)?;
    Ok(envelope)
}

/// The zero-bond single-comparison envelope including the actual tail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZeroBond {
    pub positions: u128,
    pub raw_bytes: u128,
    pub work: u128,
}

impl ZeroBond {
    pub fn check(self, unbonded: u128) -> Result<(), Error> {
        if self.positions > ZERO_BOND_POSITIONS
            || self.raw_bytes > ZERO_BOND_RAW_BYTES
            || self.work > unbonded
        {
            return Err(Error::InvalidValue("zero-bond envelope"));
        }
        Ok(())
    }
}

/// One mapping-0 migration job. M is 1073741824 per replacement position
/// plus both migration panels including loads and the candidate tail. At
/// posting the panels are worst panels with four candidate A reserved, at
/// measurement the actual prescribed panels and uncovered count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MigrationWork {
    pub positions: u128,
    pub panels: [u128; 2],
    pub tail: u128,
}

impl MigrationWork {
    /// The posting reserve on worst panels and four candidate A.
    pub fn posting(
        old: &SafetyPrice,
        candidate: &SafetyPrice,
        positions: u128,
    ) -> Result<Self, Error> {
        Self::posting_priced(old.price()?, candidate.price()?, positions)
    }

    /// The posting reserve on two endpoint prices: both worst panels and
    /// [`TEST_RESERVE`] candidate tests.
    pub fn posting_priced(
        old: PanelPrice,
        candidate: PanelPrice,
        positions: u128,
    ) -> Result<Self, Error> {
        Ok(Self {
            positions,
            panels: [old.panel, candidate.panel],
            tail: candidate.tests(TEST_RESERVE)?,
        })
    }

    /// The measured job: the actual prescribed panels and A per uncovered
    /// candidate test.
    pub fn measured(
        panels: [u128; 2],
        candidate: PanelPrice,
        uncovered: u128,
        positions: u128,
    ) -> Result<Self, Error> {
        Ok(Self {
            positions,
            panels,
            tail: candidate.tests(uncovered)?,
        })
    }

    pub fn total(&self) -> Result<u128, Error> {
        sum([
            POSITION_COST
                .checked_mul(self.positions)
                .ok_or(ARITHMETIC)?,
            self.panels[0],
            self.panels[1],
            self.tail,
        ])
    }
}

/// The two parent ceilings a migration outcome must respect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwitchCeilings {
    pub predecessor: u128,
    pub successor: u128,
}

/// The limits of one mapping-0 migration check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MigrationLimits {
    /// UnbondedBudget, applied to M alone even with backing.
    pub unbonded: u128,
    /// The one-unit position limit of the mandatory job alone, `d ≤ 32768`.
    pub positions: u128,
    /// The live parent position limit for the d+1 forward position.
    pub forward_positions: u128,
    pub ceilings: SwitchCeilings,
}

/// Check a mapping-0 migration: the one-unit `d` limit of the mandatory job
/// and separately `d+1` under the live position limit (10 §6),
/// `M ≤ UnbondedBudget` alone even with backing, and for each outcome X
/// separately `M + 2p(X) + 4A(X) + 1073741824 + max(V, L(X)+J_X(32767))`
/// within its ceilings: the predecessor for failure, both for success.
/// Mutually exclusive outcomes are not added.
pub fn check_migration(
    work: MigrationWork,
    changed_positions: u128,
    limits: MigrationLimits,
    maxima: Maxima,
    old: &SafetyPrice,
    candidate: &SafetyPrice,
) -> Result<(), Error> {
    if changed_positions > limits.positions
        || changed_positions
            .checked_add(1)
            .is_none_or(|need| need > limits.forward_positions)
    {
        return Err(Error::InvalidValue("migration positions"));
    }
    let m = work.total()?;
    if m > limits.unbonded {
        return Err(Error::InvalidValue("migration unbonded budget"));
    }
    let outcome = |x: &SafetyPrice| sum([m, x.price()?.forward(maxima.service, x.service)?]);
    let failure = outcome(old)?;
    let success = outcome(candidate)?;
    let ceilings = limits.ceilings;
    if failure > ceilings.predecessor
        || success > ceilings.predecessor
        || success > ceilings.successor
    {
        return Err(Error::InvalidValue("migration forward capacity"));
    }
    Ok(())
}

/// The genesis capacity of a founding table on its zero model.
pub fn check_founding_capacity(
    table: &crate::ParameterTable,
    zero_model: &nacre_store::Manifest,
) -> Result<SafetyEnvelope, Error> {
    let config = zero_model.config();
    let price = SafetyPrice::of(config, table.required_value(6, "CheckLoad"))?;
    check_safety_after_decay(
        CapacityParameters::from_table(table),
        table.required_value(6, "RevealBytes"),
        &price,
        Maxima::genesis(&price)?,
        shortest_editable_field(zero_model)?,
        table.required_value(4, "TextBytes"),
    )
}
