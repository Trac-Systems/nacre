//! Deterministic work-unit charge from spec 03, independent of actual cache hits.
use nacre_model::Config;

use crate::{Error, Result};

/// 03 OutcomeBuild: raw work per factor unit for each prescribed generated
/// endpoint job, in addition to model work. Fixed in both policy-1 tables.
pub const OUTCOME_BUILD: u128 = 134_217_728;
/// 03 OutcomeCheck, charged once per endpoint job beside OutcomeBuild.
pub const OUTCOME_CHECK: u128 = 134_217_728;
/// Generated output allowance g per factor unit.
pub const OUTCOME_OUTPUT_IDS: usize = 128;

// Fixed 05 stored panel: loss strata, packed graded jobs and guards.
const SHORT_LOSS: (u128, usize) = (940, 160);
const LONG_LOSS: (u128, usize) = (60, 2048);
const PACKED_GRADED: (u128, usize) = (512, 256);
const SHORT_GUARDS: (u128, usize) = (28, 256);
const LONG_GUARDS: (u128, usize) = (4, 8192);
const GUARD_OUTPUT_IDS: usize = 64;

#[cfg(test)]
thread_local! {
    // Per-position evaluations, so tests can show that pricing never expands.
    static POSITION_EVALUATIONS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkItem {
    Loss {
        length: usize,
    },
    Choice {
        length: usize,
    },
    Generation {
        input_allowance: usize,
        output_allowance: usize,
    },
}

fn add(a: u128, b: u128) -> Result<u128> {
    a.checked_add(b).ok_or(Error::Overflow("work-unit sum"))
}
fn mul(a: u128, b: u128) -> Result<u128> {
    a.checked_mul(b).ok_or(Error::Overflow("work-unit product"))
}
fn sum(values: &[u128]) -> Result<u128> {
    values.iter().copied().try_fold(0, add)
}
fn product(values: &[u128]) -> Result<u128> {
    values.iter().copied().try_fold(1, mul)
}

/// Layout-specific reservations for the safety profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SafetyPrice {
    pub load: u128,
    pub job: u128,
    pub causal: u128,
    pub max_panel: u128,
    pub packed_load: u128,
    pub mandatory_side: u128,
    pub sample_side: u128,
}

/// Sampled stored positions per endpoint at default quotas, in short, long,
/// graded and generation order.
pub const DEFAULT_SAMPLE: [u64; 4] = [30, 2, 16, 1];

pub fn safety_price(
    config: &Config,
    manifest_bytes: u128,
    check_load: u128,
) -> Result<SafetyPrice> {
    safety_price_sampled(config, manifest_bytes, check_load, DEFAULT_SAMPLE)
}

/// `safety_price` with the sampled endpoint priced at the selected stratum
/// counts of the comparison's Pool policy (30, 3, 0, 0 under policy 3).
pub fn safety_price_sampled(
    config: &Config,
    manifest_bytes: u128,
    check_load: u128,
    sample: [u64; 4],
) -> Result<SafetyPrice> {
    let cost = WorkCost::new(config)?;
    let packed = packed_bytes(config)?;
    let packed_load = mul(check_load, packed)?;
    let causal = cost.safety_causal()?;
    Ok(SafetyPrice {
        load: cost.cold(manifest_bytes)?,
        job: cost.safety_job()?,
        causal,
        max_panel: cost.with_safety_panel(cost.worst_stored_panel(manifest_bytes)?)?,
        packed_load,
        mandatory_side: add(packed_load, mul(2, causal)?)?,
        sample_side: add(cost.check_endpoint(sample, packed, check_load)?, causal)?,
    })
}

/// Validated config-derived terms of W(l). Bypassed blocks are charged in
/// full, even though the forward pass skips their actual computation.
#[derive(Clone, Copy, Debug)]
pub struct WorkCost {
    max_length: usize,
    constant: u128,
    pool: u128,
    attended: u128,
    stored: u128,
}

impl WorkCost {
    pub fn new(config: &Config) -> Result<Self> {
        let ([constant, pool, attended], stats) = config
            .work_position_terms()
            .map_err(|_| Error::Shape("cost config"))?;
        Ok(Self {
            max_length: config.t,
            constant,
            pool,
            attended,
            stored: stats.parameters,
        })
    }

    pub fn position(&self, visible: usize) -> Result<u128> {
        #[cfg(test)]
        POSITION_EVALUATIONS.with(|count| count.set(count.get() + 1));
        if !(1..=self.max_length).contains(&visible) {
            return Err(Error::InvalidInput("cost visible length"));
        }
        let p = (visible / 4) as u128;
        let s = add(mul(4, p.min(512))?, (visible % 4) as u128)?;
        sum(&[self.constant, mul(self.pool, p)?, mul(self.attended, s)?])
    }

    /// Sum over visible lengths 1 through n using exact integer block sums.
    pub fn prefix(&self, n: usize) -> Result<u128> {
        if n > self.max_length {
            return Err(Error::InvalidInput("cost prefix length"));
        }
        let n = n as u128;
        let p = pool_sum(n)?;
        let capped_p = add(pool_sum(n.min(2048))?, mul(512, n.saturating_sub(2048))?)?;
        let r = n % 4;
        let remainders = add(mul(6, n / 4)?, mul(r, add(r, 1)?)? / 2)?;
        let s = add(mul(4, capped_p)?, remainders)?;
        sum(&[
            mul(n, self.constant)?,
            mul(self.pool, p)?,
            mul(self.attended, s)?,
        ])
    }

    pub fn item(&self, item: WorkItem) -> Result<u128> {
        match item {
            WorkItem::Loss { length } if length >= 2 => self.prefix(length),
            WorkItem::Choice { length } if length > 0 && length < self.max_length => {
                self.prefix(length)
            }
            WorkItem::Generation {
                input_allowance: n,
                output_allowance: g,
            } if n > 0 && g > 0 => self.generation(n, g),
            _ => Err(Error::InvalidInput("cost item length")),
        }
    }

    /// 03 serial generation `J(n) + 64 (J(n+g) − J(n))` for 1 ≤ n and
    /// 1 ≤ g ≤ T − n. The factor 64 prices serial decoding.
    pub fn generation(&self, n: usize, g: usize) -> Result<u128> {
        if n == 0 || g == 0 {
            return Err(Error::InvalidInput("generation work"));
        }
        let total = n
            .checked_add(g)
            .ok_or(Error::Overflow("generation allowance"))?;
        let prefix = self.prefix(n)?;
        let tail = self
            .prefix(total)?
            .checked_sub(prefix)
            .ok_or(Error::Overflow("generation charge"))?;
        add(prefix, mul(64, tail)?)
    }

    /// `Extra(h) = (OutcomeBuild + OutcomeCheck) h`, charged once per
    /// prescribed generated endpoint job even when a pair shares scratch.
    pub fn outcome_extra(factor: u16) -> Result<u128> {
        if factor == 0 {
            return Err(Error::InvalidInput("outcome factor"));
        }
        mul(add(OUTCOME_BUILD, OUTCOME_CHECK)?, u128::from(factor))
    }

    /// `A(n,h) = J(n) + 64 (J(n+g) − J(n)) + Extra(h)` with g = 128h, the
    /// production reservation of one generated job at one endpoint. It
    /// excludes the endpoint's single load and manifest charge.
    pub fn outcome_job(&self, input_ids: usize, factor: u16) -> Result<u128> {
        let output = OUTCOME_OUTPUT_IDS
            .checked_mul(usize::from(factor))
            .ok_or(Error::Overflow("outcome output allowance"))?;
        add(
            self.generation(input_ids, output)?,
            Self::outcome_extra(factor)?,
        )
    }

    /// `J(n+g) + Extra(h)`, a local causal check of one generated job at one
    /// endpoint without the serial multiplier or the packed load.
    pub fn outcome_causal(&self, input_ids: usize, factor: u16) -> Result<u128> {
        let output = OUTCOME_OUTPUT_IDS
            .checked_mul(usize::from(factor))
            .ok_or(Error::Overflow("outcome output allowance"))?;
        let total = input_ids
            .checked_add(output)
            .filter(|&total| input_ids > 0 && total <= self.max_length)
            .ok_or(Error::InvalidInput("outcome causal allowance"))?;
        add(self.prefix(total)?, Self::outcome_extra(factor)?)
    }

    pub fn safety_job(&self) -> Result<u128> {
        add(self.generation(256, 64)?, Self::outcome_extra(1)?)
    }

    pub fn safety_causal(&self) -> Result<u128> {
        add(self.prefix(320)?, Self::outcome_extra(1)?)
    }

    pub fn with_safety_panel(&self, stored: u128) -> Result<u128> {
        add(
            stored,
            mul(
                u128::from(nacre_codec::exam::SAFETY_QUOTA),
                self.safety_job()?,
            )?,
        )
    }

    /// Worst fixed 05 panel at this endpoint, P₀, including one load and
    /// manifest charge. Graded jobs are 512 packed prefixes of length 256.
    pub fn worst_stored_panel(&self, manifest_bytes: u128) -> Result<u128> {
        let (count, length) = PACKED_GRADED;
        self.stored_with(mul(count, self.prefix(length)?)?, manifest_bytes)
    }

    /// The actual small draw at this endpoint: fixed loss and guard
    /// reservations with the actual stored graded prefixes, plus one load.
    pub fn stored_panel(
        &self,
        graded: impl IntoIterator<Item = usize>,
        manifest_bytes: u128,
    ) -> Result<u128> {
        let graded = graded.into_iter().try_fold(0, |total, length| {
            if length == 0 {
                return Err(Error::InvalidInput("graded prefix length"));
            }
            add(total, self.prefix(length)?)
        })?;
        self.stored_with(graded, manifest_bytes)
    }

    fn stored_with(&self, graded: u128, manifest_bytes: u128) -> Result<u128> {
        let mut total = add(self.cold(manifest_bytes)?, graded)?;
        for (count, length) in [SHORT_LOSS, LONG_LOSS] {
            total = add(total, mul(count, self.prefix(length)?)?)?;
        }
        for (count, length) in [SHORT_GUARDS, LONG_GUARDS] {
            total = add(
                total,
                mul(count, self.generation(length, GUARD_OUTPUT_IDS)?)?,
            )?;
        }
        Ok(total)
    }

    /// One cold causal job through `n` input positions, including the load
    /// and manifest charge. Service jobs use n = 32767.
    pub fn service(&self, n: usize, manifest_bytes: u128) -> Result<u128> {
        if n == 0 {
            return Err(Error::InvalidInput("service length"));
        }
        add(self.cold(manifest_bytes)?, self.prefix(n)?)
    }

    /// One packed load plus the exact causal prefixes of a service, bounty
    /// or other mandatory auxiliary check at this endpoint.
    pub fn check_auxiliary(
        &self,
        lengths: impl IntoIterator<Item = usize>,
        packed_bytes: u128,
        check_load: u128,
    ) -> Result<u128> {
        lengths
            .into_iter()
            .try_fold(mul(check_load, packed_bytes)?, |total, length| {
                if length == 0 {
                    return Err(Error::InvalidInput("auxiliary check length"));
                }
                add(total, self.prefix(length)?)
            })
    }

    /// One packed load plus causal prefix work for each independently
    /// verified job at this endpoint. Generation charges the full causal
    /// allowance without the serial producer multiplier.
    pub fn check_cost(
        &self,
        jobs: impl IntoIterator<Item = WorkItem>,
        packed_bytes: u128,
        check_load: u128,
    ) -> Result<u128> {
        jobs.into_iter()
            .try_fold(mul(check_load, packed_bytes)?, |total, job| {
                let work = match job {
                    WorkItem::Generation {
                        input_allowance,
                        output_allowance,
                    } if input_allowance > 0 && output_allowance > 0 => self.prefix(
                        input_allowance
                            .checked_add(output_allowance)
                            .ok_or(Error::Overflow("generation check allowance"))?,
                    )?,
                    _ => self.item(job)?,
                };
                add(total, work)
            })
    }

    /// Reserve local work for a sampled endpoint. Quotas are supplied by
    /// the authenticated comparison policy, in short, long, graded and
    /// generation order.
    pub fn check_endpoint(
        &self,
        quotas: [u64; 4],
        packed_bytes: u128,
        check_load: u128,
    ) -> Result<u128> {
        quotas
            .into_iter()
            .zip([160, 2048, 256, 8256])
            .try_fold(mul(check_load, packed_bytes)?, |total, (count, length)| {
                add(total, mul(u128::from(count), self.prefix(length)?)?)
            })
    }

    pub fn cold(&self, manifest_bytes: u128) -> Result<u128> {
        add(mul(16384, self.stored)?, mul(4096, manifest_bytes)?)
    }

    pub fn cost(&self, items: &[WorkItem], manifest_bytes: u128) -> Result<u128> {
        items
            .iter()
            .try_fold(self.cold(manifest_bytes)?, |total, &item| {
                add(total, self.item(item)?)
            })
    }
}

/// Score 03's model pack without reading any weight fields.
pub fn packed_bytes(config: &Config) -> Result<u128> {
    let table = config.tensor_table().map_err(|error| match error {
        nacre_model::Error::Allocation(message) => Error::Allocation(message),
        _ => Error::Shape("packed tensor table"),
    })?;
    table.iter().try_fold(0, |total, spec| {
        let (rows, cols, scalar) = crate::weights::tensor_rows(&spec.name, &spec.shape)?;
        let width = crate::weights::group_width(&spec.name, cols, scalar);
        let cells = mul(rows as u128, cols as u128)?;
        let groups = mul(rows as u128, cols.div_ceil(width) as u128)?;
        add(total, add(cells, mul(4, groups)?)?)
    })
}

/// Sum of floor(l/4) for 1 <= l <= n. The zero-length prefix is allowed.
fn pool_sum(n: u128) -> Result<u128> {
    let q = n / 4;
    add(
        product(&[2, q, q.saturating_sub(1)])?,
        mul(q, add(n % 4, 1)?)?,
    )
}

pub fn cost(items: &[WorkItem], config: &Config, manifest_bytes: u128) -> Result<u128> {
    WorkCost::new(config)?.cost(items, manifest_bytes)
}

/// Charge 02's reserved changed positions in addition to the complete model
/// evaluation charges. The caller supplies distinct baseline/candidate costs.
pub fn block_cost(model_costs: &[u128], charged_positions: u128) -> Result<u128> {
    add(
        sum(model_costs)?,
        product(&[16384, 65536, charged_positions])?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safety_panel_and_dispute_prices() {
        let config = Config::nacre();
        let bytes = config.layout_stats().unwrap().encoded_bytes;
        let price = safety_price(&config, bytes, 500).unwrap();
        assert_eq!(price.job, 921_693_079_552);
        assert_eq!(price.max_panel, 138_810_727_480_320);
        assert_eq!(price.load + price.job, 9_932_977_580_032);
        assert_eq!(price.mandatory_side, price.packed_load + 2 * price.causal);
        assert_eq!(
            block_cost(&[price.max_panel; 2], 4096).unwrap(),
            282_019_501_471_744
        );
        assert_eq!(
            block_cost(&[price.max_panel; 5], 4096).unwrap(),
            698_451_683_912_704
        );
    }

    #[test]
    fn large_cost_vector() {
        let cost = WorkCost::new(&Config::nacre()).unwrap();
        assert_eq!(cost.position(1).unwrap(), 210436448);
    }

    #[test]
    fn production_panel_and_historical_job_reserves() {
        use nacre_model::GrowthAxis::Residual;
        let start = Config::nacre();
        let launch = WorkCost::new(&start).unwrap();
        let bytes = start.layout_stats().unwrap().encoded_bytes;
        assert_eq!(launch.position(2051).unwrap(), 219_931_488);
        assert_eq!(launch.position(2052).unwrap(), 219_919_552);
        assert_eq!(launch.cold(bytes).unwrap(), 9_011_284_500_480);
        for (item, expected) in [
            (WorkItem::Loss { length: 160 }, 9_045_013_228_800),
            (WorkItem::Loss { length: 2048 }, 9_451_967_324_160),
            (WorkItem::Choice { length: 256 }, 9_065_307_383_808),
            (
                WorkItem::Generation {
                    input_allowance: 256,
                    output_allowance: 64,
                },
                9_932_709_144_576,
            ),
            (
                WorkItem::Generation {
                    input_allowance: 8192,
                    output_allowance: 64,
                },
                11_716_364_001_280,
            ),
        ] {
            assert_eq!(launch.cost(&[item], bytes).unwrap(), expected);
        }
        let panel = start.worst_panel_work().unwrap();
        assert_eq!(block_cost(&[panel; 2], 4095).unwrap(), 267_271_338_457_088);
        assert_eq!(block_cost(&[panel; 4], 4096).unwrap(), 530_146_777_886_720);
        assert_eq!(block_cost(&[panel; 5], 4096).unwrap(), 661_583_960_730_624);

        let mut mixed = start.grown(None, Residual, 768).unwrap();
        let child = WorkCost::new(&mixed).unwrap();
        let mixed_panel = mixed.worst_panel_work().unwrap();
        assert_eq!(mixed_panel, 156_006_672_432_128);
        assert_eq!(
            block_cost(&[panel, mixed_panel], 1212).unwrap(),
            288_745_230_366_720
        );
        let historical = child
            .cost(
                &[WorkItem::Loss { length: 32767 }],
                mixed.layout_stats().unwrap().encoded_bytes,
            )
            .unwrap();
        assert_eq!(historical, 18_964_578_127_264);
        assert_eq!(
            block_cost(&[mixed_panel; 2], 1).unwrap() + historical,
            330_978_996_733_344
        );
        for layer in mixed.layers.iter_mut().chain([&mut mixed.mtp]) {
            layer.h = mixed.h;
        }
        assert_eq!(mixed.layout_stats().unwrap().parameters, 824_008_064);
        assert_eq!(mixed.worst_panel_work().unwrap(), 192_232_104_852_480);
    }

    fn position_evaluations() -> u64 {
        POSITION_EVALUATIONS.with(std::cell::Cell::get)
    }

    // The 320B uniform layout from spec 02, as in the rules capacity tests.
    fn large_layout() -> Config {
        use nacre_model::{AttentionKind, AttentionShape, ExpertSlot, FeedForward};
        let mut config = Config::nacre();
        (config.h, config.n) = (4096, 45);
        config.layers = (0..config.n)
            .map(|index| {
                let mut layer = config.initial_layer(index);
                layer.shape = match layer.attention {
                    AttentionKind::Linear => AttentionShape::Linear { b: 64, c: 128 },
                    AttentionKind::Sparse => AttentionShape::Sparse {
                        a: 64,
                        u: 256,
                        w: 256,
                        q: 1536,
                        k: 512,
                        j: 32,
                        i: 128,
                    },
                };
                layer.feed_forward = if index < config.z {
                    FeedForward::Dense { width: 12288 }
                } else {
                    FeedForward::Moe {
                        width: 2048,
                        slots: (0..288)
                            .map(|id| ExpertSlot { id, enabled: true })
                            .collect(),
                    }
                };
                layer
            })
            .collect();
        config.mtp = config.layers[3].clone();
        config
    }

    fn layouts() -> [(&'static str, Config); 4] {
        use nacre_model::GrowthAxis::Residual;
        [
            ("tiny", Config::nacre_tiny()),
            ("launch", Config::nacre()),
            (
                "wider_residual",
                Config::nacre().grown(None, Residual, 768).unwrap(),
            ),
            ("large", large_layout()),
        ]
    }

    // reference/traces-node/prices/prices.json "layouts": W(l) terms, cold
    // load, packed bytes, worst stored panel P₀ and the 32767-input service.
    const LAYOUTS: [(&str, [u128; 7]); 4] = [
        (
            "tiny",
            [
                12_697_130,
                36,
                64,
                82_356_084_736,
                6_276_822,
                7_409_885_650_816,
                507_397_824_982,
            ],
        ),
        (
            "launch",
            [
                210_432_096,
                1120,
                4352,
                9_011_284_500_480,
                607_627_264,
                131_437_182_843_904,
                16_339_945_549_728,
            ],
        ),
        (
            "wider_residual",
            [
                250_876_512,
                1120,
                4352,
                10_310_674_898_944,
                691_883_264,
                156_006_672_432_128,
                18_964_578_127_264,
            ],
        ),
        (
            "large",
            [
                16_897_805_118,
                45_936,
                371_712,
                5_255_972_160_524_288,
                360_387_155_158,
                15_088_062_602_465_024,
                5_840_009_595_110_594,
            ],
        ),
    ];

    #[test]
    fn layout_terms_stored_panel_service_and_exact_prefixes() {
        for ((name, config), (pinned, terms)) in layouts().iter().zip(LAYOUTS) {
            assert_eq!(*name, pinned);
            let cost = WorkCost::new(config).unwrap();
            let bytes = config.layout_stats().unwrap().encoded_bytes;
            let before = position_evaluations();
            assert_eq!(
                [
                    cost.constant,
                    cost.pool,
                    cost.attended,
                    cost.cold(bytes).unwrap(),
                    packed_bytes(config).unwrap(),
                    cost.worst_stored_panel(bytes).unwrap(),
                    cost.service(32767, bytes).unwrap(),
                ],
                terms,
                "{name}"
            );
            assert_eq!(
                cost.worst_stored_panel(bytes).unwrap(),
                config.worst_panel_work().unwrap()
            );
            assert_eq!(
                cost.service(32767, bytes).unwrap(),
                config.service_work().unwrap()
            );
            // The packed 256-position job is exactly 512 graded prefixes.
            assert_eq!(
                cost.stored_panel([256; 512], bytes).unwrap(),
                cost.worst_stored_panel(bytes).unwrap()
            );
            assert_eq!(position_evaluations(), before, "{name} expanded positions");
        }
        let launch = WorkCost::new(&Config::nacre()).unwrap();
        for (n, expected) in [
            (160, 33_728_728_320),
            (256, 54_022_883_328),
            (512, 108_349_329_408),
            (640, 135_626_388_480),
            (2048, 440_682_823_680),
            (2051, 441_342_605_088),
            (2052, 441_562_524_640),
            (2053, 441_782_448_544),
            (8192, 1_797_184_880_640),
            (8320, 1_825_557_734_400),
            (32767, 7_328_661_049_248),
            (1_032_192, 375_562_304_880_640),
            (1_048_319, 383_797_118_459_808),
            (1_048_320, 383_797_631_334_400),
            (1_048_321, 383_798_144_213_344),
            (1_048_575, 383_928_425_058_208),
            (1_048_576, 383_928_938_004_480),
        ] {
            assert_eq!(launch.prefix(n).unwrap(), expected, "J({n})");
        }
        assert!(launch.prefix(1_048_577).is_err());
        assert_eq!(launch.generation(1, 1).unwrap(), 13_678_647_648);
        assert_eq!(
            launch.generation(1_048_574, 1).unwrap(),
            383_960_741_425_312
        );
        assert_eq!(
            launch.generation(1_048_575, 1).unwrap(),
            383_961_253_619_616
        );
        for (n, g) in [(0, 1), (1, 0), (1_048_576, 1), (1_048_575, 2)] {
            assert!(launch.generation(n, g).is_err(), "generation({n}, {g})");
        }
        assert_eq!(
            launch.generation(usize::MAX, 1),
            Err(Error::Overflow("generation allowance"))
        );
        assert!(launch.stored_panel([256, 0], 0).is_err());
        assert!(launch.service(0, 0).is_err());
        assert!(launch.check_auxiliary([0], 1, 500).is_err());
    }

    #[test]
    fn outcome_jobs_by_class_and_factor_without_expanding_positions() {
        let [_, (_, launch), _, (_, large)] = layouts();
        // input_ids, factor, A without load, dispute pair with both loads,
        // causal check without load. prices.json "endpoints", 03 launch table.
        for (config, rows) in [
            (
                &launch,
                &[
                    (
                        512,
                        1,
                        1_854_349_545_472,
                        21_731_268_091_904,
                        135_894_823_936,
                    ),
                    (
                        8192,
                        1,
                        3_613_315_956_736,
                        25_249_200_914_432,
                        1_825_826_169_856,
                    ),
                    (
                        1024,
                        2,
                        3_753_626_378_240,
                        25_529_821_757_440,
                        273_686_915_072,
                    ),
                    (
                        16384,
                        2,
                        7_292_432_678_912,
                        32_607_434_358_784,
                        3_680_170_330_112,
                    ),
                    (
                        1_032_192,
                        126,
                        902_657_020_788_736,
                        1_823_336_610_578_432,
                        383_831_454_201_856,
                    ),
                ][..],
            ),
            (
                &large,
                &[
                    (
                        512,
                        1,
                        148_938_653_762_560,
                        10_809_821_628_573_696,
                        10_893_453_849_856,
                    ),
                    (
                        8192,
                        1,
                        289_717_179_940_864,
                        11_091_378_680_930_304,
                        146_545_462_210_816,
                    ),
                    (
                        1_032_192,
                        126,
                        54_904_003_782_180_864,
                        120_319_951_885_410_304,
                        24_822_497_044_962_816,
                    ),
                ][..],
            ),
        ] {
            let cost = WorkCost::new(config).unwrap();
            let cold = cost
                .cold(config.layout_stats().unwrap().encoded_bytes)
                .unwrap();
            for &(n, factor, job, pair, causal) in rows {
                let before = position_evaluations();
                assert_eq!(cost.outcome_job(n, factor).unwrap(), job);
                assert_eq!(2 * (cold + job), pair);
                assert_eq!(cost.outcome_causal(n, factor).unwrap(), causal);
                assert_eq!(position_evaluations(), before);
            }
        }
        // 03 "Model work" column: A minus both fixed outcome charges.
        let cost = WorkCost::new(&launch).unwrap();
        assert_eq!(cost.generation(512, 128).unwrap(), 1_854_081_110_016);
        assert_eq!(cost.generation(8192, 128).unwrap(), 3_613_047_521_280);
        assert_eq!(cost.prefix(512 + 128).unwrap(), 135_626_388_480);
        assert_eq!(cost.prefix(8192 + 128).unwrap(), 1_825_557_734_400);
        // Factor 1 retrieval replay with both packed loads, 4259279603712.
        let packed = packed_bytes(&launch).unwrap();
        let one = cost.check_auxiliary([8320], packed, 500).unwrap()
            + WorkCost::outcome_extra(1).unwrap();
        assert_eq!(2 * one, 4_259_279_603_712);
        assert_eq!(
            cost.check_auxiliary([8192 + 128], packed, 500).unwrap() + 268_435_456,
            cost.outcome_causal(8192, 1).unwrap() + 500 * packed
        );
        assert_eq!(WorkCost::outcome_extra(126).unwrap(), 33_822_867_456);
        assert!(WorkCost::outcome_extra(0).is_err());
        assert!(cost.outcome_job(0, 1).is_err());
        assert!(cost.outcome_causal(0, 1).is_err());
        // The widest launch retrieval job fills all but 256 positions.
        assert!(cost.outcome_job(1_032_192 + 256, 126).is_ok());
        assert!(cost.outcome_job(1_032_192 + 257, 126).is_err());
        assert!(cost.outcome_causal(1_032_192 + 257, 126).is_err());
        // An exponent near the cap only grows the checked product.
        assert_eq!(
            WorkCost::outcome_extra(u16::MAX).unwrap(),
            268_435_456 * 65_535
        );
    }

    #[test]
    fn check_endpoint_and_auxiliary_share_one_packed_load() {
        let launch = Config::nacre();
        let cost = WorkCost::new(&launch).unwrap();
        let packed = packed_bytes(&launch).unwrap();
        let stored = cost.check_endpoint([30, 2, 16, 1], packed, 500).unwrap();
        assert_eq!(2 * stored, 9_745_555_992_576);
        assert_eq!(
            stored,
            cost.check_auxiliary(
                std::iter::repeat_n(160, 30)
                    .chain([2048; 2])
                    .chain([256; 16])
                    .chain([8256]),
                packed,
                500
            )
            .unwrap()
        );
        assert_eq!(cost.check_auxiliary([], packed, 500).unwrap(), 500 * packed);
        assert!(cost.check_auxiliary([], u128::MAX, 2).is_err());
    }

    #[test]
    fn prefix_charge_matches_position_sum_and_bypass() {
        let mut config = Config::nacre_tiny();
        config.layers[0].bypass = true;
        assert!(WorkCost::new(&config).is_err());
        config.layers[0].bypass = false;
        let mut layer = config.layers[1].clone();
        config.layers.push(layer.clone());
        config.n += 1;
        let cost = WorkCost::new(&config).unwrap();
        layer.bypass = true;
        config.layers[4] = layer;
        let bypass = WorkCost::new(&config).unwrap();
        let mut total = 0;
        for n in 1..=2060 {
            total += cost.position(n).unwrap();
            assert_eq!(cost.prefix(n).unwrap(), total);
            assert_eq!(bypass.prefix(n).unwrap(), total);
        }
        let charge = cost
            .item(WorkItem::Generation {
                input_allowance: 2050,
                output_allowance: 10,
            })
            .unwrap();
        assert_eq!(
            charge,
            cost.prefix(2050).unwrap() + 64 * (total - cost.prefix(2050).unwrap())
        );
        assert!(
            cost.item(WorkItem::Generation {
                input_allowance: config.t,
                output_allowance: 1
            })
            .is_err()
        );
        assert!(cost.cold(u128::MAX).is_err());
        assert!(block_cost(&[u128::MAX], 1).is_err());
    }
}
