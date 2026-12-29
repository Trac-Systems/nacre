use crate::{Block, Error, LayoutStats, Result};

pub const STREAMS: usize = 4;
pub const MIX_ROWS: usize = 24;
pub const SINKHORN_STEPS: usize = 20;
pub const CONV_KERNEL: usize = 4;
pub const POOL_SIZE: usize = 4;
pub const SELECTED_POOLS: usize = 512;
pub const SELECTED_EXPERTS: usize = 8;
pub const EXPERT_PAGE_SIZE: u64 = 288;
pub const MAX_DIMENSION: usize = u32::MAX as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Profile {
    Nacre,
    NacreTiny,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttentionKind {
    Linear,
    Sparse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpertSlot {
    pub id: u32,
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FeedForward {
    Dense {
        width: usize,
    },
    Moe {
        width: usize,
        slots: Vec<ExpertSlot>,
    },
}

impl FeedForward {
    /// Ordered router rows, including disabled experts.
    pub fn slots(&self) -> &[ExpertSlot] {
        match self {
            Self::Dense { .. } => &[],
            Self::Moe { slots, .. } => slots,
        }
    }

    /// Address space, including holes, rounded up to a page. Dense layers have no slots.
    pub fn address_space(&self) -> u64 {
        match self {
            Self::Dense { .. } => 0,
            Self::Moe { slots, .. } => slots.last().map_or(0, |slot| {
                ((u64::from(slot.id) / EXPERT_PAGE_SIZE + 1) * EXPERT_PAGE_SIZE)
                    .min(u64::from(u32::MAX) + 1)
            }),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayerConfig {
    pub attention: AttentionKind,
    pub h: usize,
    pub shape: AttentionShape,
    pub feed_forward: FeedForward,
    pub bypass: bool,
}

/// Stored local dimensions. R is derived from B and C.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttentionShape {
    Linear {
        b: usize,
        c: usize,
    },
    Sparse {
        a: usize,
        u: usize,
        w: usize,
        q: usize,
        k: usize,
        j: usize,
        i: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum GrowthAxis {
    Residual = 0,
    BlockWidth = 1,
    KdaHeads = 2,
    KdaChannels = 3,
    MlaHeads = 4,
    KeyChannels = 5,
    ValueChannels = 6,
    QueryRank = 7,
    KvRank = 8,
    IndexHeads = 9,
    IndexChannels = 10,
}

impl GrowthAxis {
    pub const ALL: [Self; 11] = [
        Self::Residual,
        Self::BlockWidth,
        Self::KdaHeads,
        Self::KdaChannels,
        Self::MlaHeads,
        Self::KeyChannels,
        Self::ValueChannels,
        Self::QueryRank,
        Self::KvRank,
        Self::IndexHeads,
        Self::IndexChannels,
    ];

    pub fn from_code(code: u8) -> Option<Self> {
        Self::ALL.get(usize::from(code)).copied()
    }
}

/// Symbols of the profile table in 01. `d`, `f` and `e` are the initial
/// sizes, while `layers` and `mtp` describe the actual structural layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    historical: bool,
    pub profile: Profile,
    /// Vocabulary rows.
    pub v: usize,
    /// Maximum sequence length.
    pub t: usize,
    /// Width per residual stream.
    pub h: usize,
    /// Number of main layers.
    pub n: usize,
    /// Number of initial dense layers.
    pub z: usize,
    /// Initial dense intermediate width.
    pub d: usize,
    /// Initial expert intermediate width.
    pub f: usize,
    /// Initially allocated and enabled routed slots per MoE.
    pub e: usize,
    /// KDA heads.
    pub b: usize,
    /// KDA channels per head.
    pub c: usize,
    /// KDA total channels (B C).
    pub r: usize,
    /// MLA query and KV heads.
    pub a: usize,
    /// MLA query and key channels.
    pub u: usize,
    /// MLA value channels.
    pub w: usize,
    /// MLA query rank.
    pub q: usize,
    /// MLA KV rank.
    pub k: usize,
    /// Index heads.
    pub j: usize,
    /// Index channels per head.
    pub i: usize,
    pub layers: Vec<LayerConfig>,
    pub mtp: LayerConfig,
}

/// The arithmetic rows in 01. Per-component rows describe initial sizes;
/// the subtotals describe the actual layout, including grown tensors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParameterCounts {
    pub vocabulary_matrix: u128,
    pub common: u128,
    pub linear: u128,
    pub sparse: u128,
    pub dense: u128,
    pub expert: u128,
    pub moe: u128,
    pub main_and_norm: u128,
    pub mtp: u128,
    pub total: u128,
    pub active: u128,
    pub bytes: u128,
}

pub(crate) fn product(values: &[u128]) -> Result<u128> {
    values.iter().try_fold(1u128, |a, b| {
        a.checked_mul(*b).ok_or(Error::Capacity("shape product"))
    })
}

pub(crate) fn sum(values: &[u128]) -> Result<u128> {
    values.iter().try_fold(0u128, |a, b| {
        a.checked_add(*b).ok_or(Error::Capacity("parameter total"))
    })
}

pub(crate) fn shape_count(shape: &[usize]) -> Result<u128> {
    shape.iter().try_fold(1u128, |a, &b| {
        a.checked_mul(b as u128)
            .ok_or(Error::Capacity("shape product"))
    })
}

pub(crate) fn allocation_bytes(count: u128) -> Result<u128> {
    let bytes = product(&[count, 4])?;
    if bytes > isize::MAX as u128 {
        return Err(Error::Allocation("fp32 byte count"));
    }
    Ok(bytes)
}

impl Config {
    /// Copy the profile and dimensions with caller-owned layer storage.
    pub fn with_layers(&self, layers: Vec<LayerConfig>, mtp: LayerConfig) -> Self {
        Self {
            layers,
            mtp,
            ..*self
        }
    }

    pub fn nacre() -> Self {
        Self::initial(Profile::Nacre, false)
    }

    pub fn nacre_tiny() -> Self {
        Self::initial(Profile::NacreTiny, false)
    }

    /// The archived production profile used when replaying historical rules.
    pub fn nacre_historical() -> Self {
        Self::initial(Profile::Nacre, true)
    }

    pub fn is_historical(&self) -> bool {
        self.historical
    }

    pub fn manifest_format(&self) -> u16 {
        if self.profile == Profile::Nacre && !self.historical {
            2
        } else {
            1
        }
    }

    pub fn initial_h(&self) -> usize {
        match (self.profile, self.historical) {
            (Profile::NacreTiny, _) => 16,
            (Profile::Nacre, true) => 2048,
            (Profile::Nacre, false) => 512,
        }
    }

    fn initial(profile: Profile, historical: bool) -> Self {
        let (h, n, z, d, f, e, b, c, a, u, w, q, k, j, i) = match (profile, historical) {
            (Profile::Nacre, false) => (
                512, 16, 3, 1536, 512, 32, 8, 64, 4, 128, 128, 256, 128, 4, 64,
            ),
            (Profile::Nacre, true) => (
                2048, 45, 3, 6144, 896, 32, 32, 128, 16, 256, 256, 768, 512, 8, 128,
            ),
            (Profile::NacreTiny, _) => (16, 4, 1, 48, 16, 12, 2, 8, 2, 8, 8, 8, 8, 2, 8),
        };
        let mtp = LayerConfig {
            attention: AttentionKind::Sparse,
            h,
            shape: AttentionShape::Sparse {
                a,
                u,
                w,
                q,
                k,
                j,
                i,
            },
            feed_forward: Self::initial_moe(f, e),
            bypass: false,
        };
        let mut config = Self {
            historical,
            profile,
            v: 154880,
            t: 1048576,
            h,
            n,
            z,
            d,
            f,
            e,
            b,
            c,
            r: b * c,
            a,
            u,
            w,
            q,
            k,
            j,
            i,
            layers: Vec::new(),
            mtp,
        };
        config.layers = (0..n).map(|l| config.initial_layer(l)).collect();
        config
    }

    fn initial_moe(width: usize, slots: usize) -> FeedForward {
        FeedForward::Moe {
            width,
            slots: (0..slots as u32)
                .map(|id| ExpertSlot { id, enabled: true })
                .collect(),
        }
    }

    /// Profile-initial dimensions and enabled slots for a main layer at
    /// its logical index, before any structural changes to that layer.
    pub fn initial_attention(&self, kind: AttentionKind) -> AttentionShape {
        match kind {
            AttentionKind::Linear => AttentionShape::Linear {
                b: self.b,
                c: self.c,
            },
            AttentionKind::Sparse => AttentionShape::Sparse {
                a: self.a,
                u: self.u,
                w: self.w,
                q: self.q,
                k: self.k,
                j: self.j,
                i: self.i,
            },
        }
    }

    pub fn initial_layer(&self, l: usize) -> LayerConfig {
        let attention = if l % 4 == 3 {
            AttentionKind::Sparse
        } else {
            AttentionKind::Linear
        };
        LayerConfig {
            attention,
            h: self.h,
            shape: self.initial_attention(attention),
            feed_forward: if l < self.z {
                FeedForward::Dense { width: self.d }
            } else {
                Self::initial_moe(self.f, self.e)
            },
            bypass: false,
        }
    }

    /// Check the profile, structural flags and all canonical size limits.
    pub fn validate(&self) -> Result<()> {
        self.parameter_counts().map(|_| ())
    }

    fn validate_layout(&self) -> Result<()> {
        let initial = Self::initial(self.profile, self.historical);
        let invalid = |message: &str| Error::InvalidConfig(message.into());
        if [
            self.v, self.t, self.z, self.d, self.f, self.e, self.b, self.c, self.r, self.a, self.u,
            self.w, self.q, self.k, self.j, self.i,
        ] != [
            initial.v, initial.t, initial.z, initial.d, initial.f, initial.e, initial.b, initial.c,
            initial.r, initial.a, initial.u, initial.w, initial.q, initial.k, initial.j, initial.i,
        ] || product(&[self.b as u128, self.c as u128])? != self.r as u128
        {
            return Err(invalid("fixed profile dimensions"));
        }
        if self.manifest_format() == 2 {
            check_axis(self.h, initial.h, 256, MAX_DIMENSION)?;
        } else if self.h != initial.h {
            return Err(invalid("fixed residual width"));
        }
        if !(initial.n..=self.layer_limit()).contains(&self.n) || self.layers.len() != self.n {
            return Err(invalid("main layer count"));
        }
        for (l, layer) in self.layers.iter().enumerate() {
            let expected = if l % 4 == 3 {
                AttentionKind::Sparse
            } else {
                AttentionKind::Linear
            };
            if l < initial.n && layer.bypass {
                return Err(invalid("initial layer bypass"));
            }
            if layer.attention != expected
                || matches!(layer.feed_forward, FeedForward::Dense { .. }) != (l < self.z)
            {
                return Err(invalid("main layer kind"));
            }
            self.validate_block(layer)?;
        }
        if self.mtp.attention != AttentionKind::Sparse
            || self.mtp.bypass
            || !matches!(self.mtp.feed_forward, FeedForward::Moe { .. })
        {
            return Err(invalid("MTP must be a non-bypassed sparse MoE"));
        }
        self.validate_block(&self.mtp)
    }

    fn validate_block(&self, layer: &LayerConfig) -> Result<()> {
        if self.manifest_format() == 1 {
            if layer.h != self.h || layer.shape != self.initial_attention(layer.attention) {
                return Err(Error::InvalidConfig("fixed block dimensions".into()));
            }
        } else {
            check_axis(layer.h, self.initial_h(), 256, self.h)?;
            match (layer.attention, layer.shape) {
                (AttentionKind::Linear, AttentionShape::Linear { b, c }) => {
                    check_axis(b, self.b, 1, MAX_DIMENSION)?;
                    check_axis(c, self.c, 64, MAX_DIMENSION)?;
                }
                (
                    AttentionKind::Sparse,
                    AttentionShape::Sparse {
                        a,
                        u,
                        w,
                        q,
                        k,
                        j,
                        i,
                    },
                ) => {
                    check_axis(a, self.a, 1, MAX_DIMENSION)?;
                    check_axis(u, self.u, 64, MAX_DIMENSION)?;
                    check_axis(w, self.w, 64, MAX_DIMENSION)?;
                    check_axis(q, self.q, 64, MAX_DIMENSION)?;
                    check_axis(k, self.k, 64, MAX_DIMENSION)?;
                    check_axis(j, self.j, 1, MAX_DIMENSION)?;
                    check_axis(i, self.i, 64, MAX_DIMENSION)?;
                }
                _ => return Err(Error::InvalidConfig("block attention dimensions".into())),
            }
        }
        self.validate_feed_forward(&layer.feed_forward)
    }

    /// Build and preflight a format-2 layout after one Grow.
    pub fn grown(&self, block: Option<Block>, axis: GrowthAxis, size: usize) -> Result<Self> {
        let mut next = self.clone();
        next.grow_in_place(block, axis, size)?;
        Ok(next)
    }

    /// Apply a Grow to a privately owned config and validate the resulting shape.
    pub fn grow_in_place(
        &mut self,
        block: Option<Block>,
        axis: GrowthAxis,
        size: usize,
    ) -> Result<()> {
        let dim = self.growth_dimension(block, axis)?;
        if size <= *dim {
            return Err(Error::InvalidConfig("Grow must increase size".into()));
        }
        let previous = std::mem::replace(dim, size);
        if let Err(error) = self.validate() {
            // Recompute the same field on a layout that has not changed owners.
            *self.growth_dimension(block, axis)? = previous;
            return Err(error);
        }
        Ok(())
    }

    fn growth_dimension(&mut self, block: Option<Block>, axis: GrowthAxis) -> Result<&mut usize> {
        use GrowthAxis::*;
        let invalid = || Error::InvalidConfig("Grow scope, size or stride".into());
        if self.manifest_format() != 2 {
            return Err(invalid());
        }
        Ok(if axis == Residual {
            if block.is_some() {
                return Err(invalid());
            }
            &mut self.h
        } else {
            let layer = match block {
                Some(Block::Main(index)) => self.layers.get_mut(index).ok_or_else(invalid)?,
                Some(Block::Mtp) => &mut self.mtp,
                None => return Err(invalid()),
            };
            match (axis, &mut layer.shape) {
                (BlockWidth, _) => &mut layer.h,
                (KdaHeads, AttentionShape::Linear { b, .. }) => b,
                (KdaChannels, AttentionShape::Linear { c, .. }) => c,
                (MlaHeads, AttentionShape::Sparse { a, .. }) => a,
                (KeyChannels, AttentionShape::Sparse { u, .. }) => u,
                (ValueChannels, AttentionShape::Sparse { w, .. }) => w,
                (QueryRank, AttentionShape::Sparse { q, .. }) => q,
                (KvRank, AttentionShape::Sparse { k, .. }) => k,
                (IndexHeads, AttentionShape::Sparse { j, .. }) => j,
                (IndexChannels, AttentionShape::Sparse { i, .. }) => i,
                _ => return Err(invalid()),
            }
        })
    }

    pub fn layer_limit(&self) -> usize {
        if self.historical { 4096 } else { MAX_DIMENSION }
    }

    pub fn slot_limit(&self) -> usize {
        if self.historical {
            65_536
        } else {
            MAX_DIMENSION
        }
    }

    pub fn intermediate_limit(&self) -> usize {
        if self.historical {
            1_048_576
        } else {
            MAX_DIMENSION
        }
    }

    fn validate_feed_forward(&self, ff: &FeedForward) -> Result<()> {
        let (width, initial) = match ff {
            FeedForward::Dense { width } => (*width, self.d),
            FeedForward::Moe { width, slots } => {
                if !(SELECTED_EXPERTS..=self.slot_limit()).contains(&slots.len())
                    || slots.windows(2).any(|pair| pair[0].id >= pair[1].id)
                    || slots.iter().filter(|slot| slot.enabled).count() < SELECTED_EXPERTS
                {
                    return Err(Error::InvalidConfig("MoE slot layout".into()));
                }
                (*width, self.f)
            }
        };
        if !(initial..=self.intermediate_limit()).contains(&width) || (width - initial) % 16 != 0 {
            return Err(Error::InvalidConfig("intermediate width".into()));
        }
        Ok(())
    }

    pub fn parameter_counts(&self) -> Result<ParameterCounts> {
        Ok(self.checked_layout()?.0)
    }

    /// Preflight the complete canonical layout before allocating tensor names,
    /// digest references, manifest bytes or weight buffers.
    pub fn layout_stats(&self) -> Result<LayoutStats> {
        Ok(self.checked_layout()?.1)
    }

    /// Full fixed 05 panel bound, including 03 load/manifest work, used
    /// for the 06 forward-capacity check before initializing growth.
    pub fn worst_panel_work(&self) -> Result<u128> {
        let ([constant, pool, attended], stats) = self.work_position_terms()?;
        let prefix = |n| work_prefix([constant, pool, attended], n);
        let generation = |n: u128| -> Result<u128> {
            let base = prefix(n)?;
            let tail = prefix(sum(&[n, 64])?)?
                .checked_sub(base)
                .ok_or(Error::Capacity("generation work"))?;
            sum(&[base, product(&[64, tail])?])
        };
        sum(&[
            product(&[940, prefix(160)?])?,
            product(&[60, prefix(2048)?])?,
            product(&[512, prefix(256)?])?,
            product(&[28, generation(256)?])?,
            product(&[4, generation(8192)?])?,
            product(&[16384, stats.parameters])?,
            product(&[4096, stats.encoded_bytes])?,
        ])
    }

    /// Largest single 14 input job on this exact layout.
    pub fn service_work(&self) -> Result<u128> {
        let (terms, stats) = self.work_position_terms()?;
        sum(&[
            work_prefix(terms, 32767)?,
            product(&[16384, stats.parameters])?,
            product(&[4096, stats.encoded_bytes])?,
        ])
    }

    /// Constant, complete-pool and selected-position coefficients of W(l),
    /// plus the stored-model accounting for the same validated config.
    pub fn work_position_terms(&self) -> Result<([u128; 3], LayoutStats)> {
        self.validate_layout()?;
        let counts = self.count_layout_with_bypass(true)?;
        let stats = self.preflight_layout(counts.total)?;
        let active = counts.active;
        let mut padding = 0;
        let mut recurrent = 0;
        let mut pool = 0;
        let mut attended = 0;
        for layer in &self.layers {
            padding = sum(&[padding, product(&[194, (self.h - layer.h) as u128])?])?;
            match layer.shape {
                AttentionShape::Linear { b, c } => {
                    recurrent = sum(&[recurrent, product(&[4, b as u128, c as u128, c as u128])?])?;
                }
                AttentionShape::Sparse { a, u, w, j, i, .. } => {
                    pool = sum(&[pool, product(&[j as u128, sum(&[i as u128, 2])?])?, 16])?;
                    attended = sum(&[
                        attended,
                        product(&[a as u128, sum(&[u as u128, w as u128, 16])?])?,
                    ])?;
                }
            }
        }
        let constant = sum(&[
            active,
            product(&[64, self.v as u128])?,
            product(&[65536, self.n as u128])?,
            recurrent,
            padding,
        ])?;
        Ok(([constant, pool, attended], stats))
    }

    fn checked_layout(&self) -> Result<(ParameterCounts, LayoutStats)> {
        self.validate_layout()?;
        let counts = self.count_layout()?;
        let stats = self.preflight_layout(counts.total)?;
        Ok((counts, stats))
    }

    // Separate from profile validation so the release checkpoint layout can be
    // tested using its actual dimensions without introducing a third profile.
    pub(crate) fn count_layout(&self) -> Result<ParameterCounts> {
        self.count_layout_with_bypass(self.manifest_format() == 2)
    }

    fn count_layout_with_bypass(&self, charge_bypassed: bool) -> Result<ParameterCounts> {
        let h = self.h as u128;
        let initial_h = self.initial_h() as u128;
        let vocabulary_matrix = product(&[self.v as u128, h])?;
        let common = common_count(initial_h)?;
        let linear = attention_count(initial_h, self.initial_attention(AttentionKind::Linear))?;
        let sparse = attention_count(initial_h, self.initial_attention(AttentionKind::Sparse))?;
        let dense = product(&[3, initial_h, self.d as u128])?;
        let expert = product(&[3, initial_h, self.f as u128])?;
        let moe = Self::moe_count(initial_h, self.f, self.e)?;
        let mut main_and_norm = h;
        let mut active = sum(&[h, h, vocabulary_matrix])?;
        for layer in &self.layers {
            let h = layer.h as u128;
            let attention = attention_count(h, layer.shape)?;
            let common = common_count(h)?;
            let ff = Self::ff_count(h, &layer.feed_forward)?;
            let block = sum(&[common, attention, ff])?;
            main_and_norm = sum(&[main_and_norm, block])?;
            if charge_bypassed || !layer.bypass {
                let active_ff = match &layer.feed_forward {
                    FeedForward::Dense { .. } => ff,
                    FeedForward::Moe { width, slots } => sum(&[
                        product(&[slots.len() as u128, sum(&[h, 1])?])?,
                        product(&[3, h, *width as u128, (SELECTED_EXPERTS + 1) as u128])?,
                    ])?,
                };
                active = sum(&[active, common, attention, active_ff])?;
            }
        }
        let mh = self.mtp.h as u128;
        let mtp = sum(&[
            attention_count(mh, self.mtp.shape)?,
            Self::ff_count(mh, &self.mtp.feed_forward)?,
            product(&[5, mh])?,
            product(&[2, mh, mh])?,
        ])?;
        let total = sum(&[vocabulary_matrix, vocabulary_matrix, main_and_norm, mtp])?;
        let bytes = product(&[total, 4])?;
        Ok(ParameterCounts {
            vocabulary_matrix,
            common,
            linear,
            sparse,
            dense,
            expert,
            moe,
            main_and_norm,
            mtp,
            total,
            active,
            bytes,
        })
    }

    fn moe_count(h: u128, width: usize, slots: usize) -> Result<u128> {
        let e = slots as u128;
        sum(&[
            product(&[e, sum(&[h, 1])?])?,
            product(&[sum(&[e, 1])?, 3, h, width as u128])?,
        ])
    }

    fn ff_count(h: u128, ff: &FeedForward) -> Result<u128> {
        match ff {
            FeedForward::Dense { width } => product(&[3, h, *width as u128]),
            FeedForward::Moe { width, slots } => Self::moe_count(h, *width, slots.len()),
        }
    }
}

fn check_axis(value: usize, initial: usize, stride: usize, max: usize) -> Result<()> {
    if !(initial..=max).contains(&value) || !(value - initial).is_multiple_of(stride) {
        return Err(Error::InvalidConfig(
            "block or residual dimension bounds".into(),
        ));
    }
    Ok(())
}

fn common_count(h: u128) -> Result<u128> {
    sum(&[product(&[194, h])?, 54])
}

fn attention_count(h: u128, shape: AttentionShape) -> Result<u128> {
    match shape {
        AttentionShape::Linear { b, c } => {
            let (b, c) = (b as u128, c as u128);
            let r = product(&[b, c])?;
            sum(&[
                product(&[4, r, h])?,
                product(&[12, r])?,
                product(&[2, c, sum(&[h, r])?])?,
                r,
                b,
                product(&[b, h])?,
                c,
            ])
        }
        AttentionShape::Sparse {
            a,
            u,
            w,
            q,
            k,
            j,
            i,
        } => {
            let [a, u, w, q, k, j, i] = [a, u, w, q, k, j, i].map(|d| d as u128);
            sum(&[
                product(&[q, h])?,
                q,
                product(&[a, u, q])?,
                product(&[k, h])?,
                k,
                product(&[a, sum(&[u, w])?, k])?,
                product(&[h, a, w])?,
                product(&[j, i, q])?,
                product(&[2, i, h])?,
                product(&[6, i])?,
                product(&[j, h])?,
            ])
        }
    }
}

// Sum floor(l/4) for 1 <= l <= n, including an incomplete final pool.
fn work_prefix([constant, pool, attended]: [u128; 3], n: u128) -> Result<u128> {
    // Sum W(l) over the independent job's visible lengths 1..n.
    let pools = pool_sum(n)?;
    let selected_pools = sum(&[
        pool_sum(n.min(2048))?,
        product(&[512, n.saturating_sub(2048)])?,
    ])?;
    let r = n % 4;
    let tail = sum(&[product(&[6, n / 4])?, product(&[r, sum(&[r, 1])?])? / 2])?;
    let selected = sum(&[product(&[4, selected_pools])?, tail])?;
    sum(&[
        product(&[n, constant])?,
        product(&[pool, pools])?,
        product(&[attended, selected])?,
    ])
}

fn pool_sum(n: u128) -> Result<u128> {
    let q = n / 4;
    sum(&[
        product(&[2, q, q.saturating_sub(1)])?,
        product(&[q, sum(&[n % 4, 1])?])?,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_parameter_arithmetic() {
        assert!(product(&[u128::MAX, 2]).is_err());
        assert!(sum(&[u128::MAX, 1]).is_err());
        assert!(allocation_bytes(u128::MAX).is_err());
        assert!(allocation_bytes(isize::MAX as u128 / 4 + 1).is_err());
        assert_eq!(shape_count(&[2, 3, 4]).unwrap(), 24);
    }
}
