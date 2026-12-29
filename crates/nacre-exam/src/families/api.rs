//! Boundary between authenticated rule data and transient generated exam work.

use std::fmt;

use nacre_codec::{BoundedString, Hash, exam::DRAW_ROWS};
use nacre_text::{MAX_TOKENS, VOCAB_SIZE};

pub const GENERATED_KIND: u8 = 25;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error<E> {
    FamilyNotImplemented(E),
    InvalidRules(&'static str),
    PendingDependency(&'static str),
    InvalidCommitment(&'static str),
}

impl<E: fmt::Display> fmt::Display for Error<E> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FamilyNotImplemented(error) => error.fmt(out),
            Self::InvalidRules(field) => write!(out, "invalid generated exam rules: {field}"),
            Self::PendingDependency(field) => write!(out, "pending generated exam input: {field}"),
            Self::InvalidCommitment(field) => {
                write!(out, "invalid generated exam commitment: {field}")
            }
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for Error<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::FamilyNotImplemented(error) => Some(error),
            _ => None,
        }
    }
}

pub type Result<T, R> = std::result::Result<T, Error<<R as JobSource>::Refusal>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InputLimit {
    AtMost(usize),
    Exact(usize),
}

impl InputLimit {
    pub fn ids(self) -> usize {
        match self {
            Self::AtMost(ids) | Self::Exact(ids) => ids,
        }
    }
}

/// The checked per-endpoint reservation. The input variant carries the band
/// class's length rule. Both work charges apply even on an early verdict.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reservations {
    pub input: InputLimit,
    pub output_ids: usize,
    pub decoded_bytes: usize,
    pub build_work: u128,
    pub check_work: u128,
}

/// Projection of one position from an authenticated policy-1 draw.
pub struct ResolvedJob<K> {
    pub key: K,
    pub seed: Hash,
    pub family: u64,
    pub generator: u16,
    pub level: u8,
    pub factor: u16,
    pub ordinal: u32,
    pub reservations: Reservations,
}

/// Trusted adapter to the rules, draw and scorer preflight.
///
/// Resolve from the frozen schedule and delayed seed after the Pool, Draw,
/// Plan and full scorer/consensus reservations have been checked. The rule
/// adapter owns family membership, class, band and ordinal validation.
pub trait JobSource: Sized {
    type Key;
    type Refusal;

    fn resolve(&self, position: u64) -> Result<ResolvedJob<Self::Key>, Self>;
    fn family_not_implemented(family: u64, generator: u16) -> Self::Refusal;
    fn word(key: &Self::Key, stream: u8, index: u32) -> Hash;
    fn pick(
        key: &Self::Key,
        stream: u8,
        index: u32,
        n: u64,
    ) -> std::result::Result<u32, nacre_codec::Error>;
}

/// A generated position whose committed metadata matches the rule adapter.
/// Construct a new job on every changed draw or verification branch.
pub struct Job<R: JobSource> {
    position: u64,
    resolved: ResolvedJob<R::Key>,
}

impl<R: JobSource> Job<R> {
    pub fn validate(source: &R, position: u64, kind: u8, ordinal: u32) -> Result<Self, R> {
        if kind != GENERATED_KIND || position < DRAW_ROWS as u64 {
            return Err(Error::InvalidCommitment("generated kind or position"));
        }
        let resolved = source.resolve(position)?;
        let reservations = resolved.reservations;
        if resolved.generator == 1
            && resolved.family < 32
            && matches!(reservations.input, InputLimit::Exact(_)) != (resolved.family == 3)
        {
            return Err(Error::InvalidRules("generated family class"));
        }
        if ordinal != resolved.ordinal {
            return Err(Error::InvalidCommitment("generated ordinal"));
        }
        if reservations.input.ids() == 0
            || reservations.output_ids == 0
            || reservations.decoded_bytes == 0
            || reservations.build_work == 0
            || reservations.check_work == 0
            || reservations.input.ids() > MAX_TOKENS.saturating_sub(reservations.output_ids)
        {
            return Err(Error::InvalidRules("generated reservations"));
        }
        Ok(Self { position, resolved })
    }

    pub fn position(&self) -> u64 {
        self.position
    }

    pub fn resolved(&self) -> &ResolvedJob<R::Key> {
        &self.resolved
    }

    pub fn context(&self) -> JobContext<'_, R> {
        JobContext { job: self }
    }

    pub(super) fn refusal(&self) -> Error<R::Refusal> {
        Error::FamilyNotImplemented(R::family_not_implemented(
            self.resolved.family,
            self.resolved.generator,
        ))
    }
}

/// Job metadata available after the draw source has been consumed by build.
///
/// ```compile_fail
/// use nacre_exam::families::{JobContext, JobSource};
///
/// fn draw_during_check<R: JobSource>(job: &JobContext<'_, R>) {
///     R::word(&job.resolved().key, 0, 0);
/// }
/// ```
pub struct JobContext<'a, R: JobSource> {
    job: &'a Job<R>,
}

impl<R: JobSource> JobContext<'_, R> {
    pub fn family(&self) -> u64 {
        self.job.resolved.family
    }

    pub fn level(&self) -> u8 {
        self.job.resolved.level
    }

    pub fn factor(&self) -> u16 {
        self.job.resolved.factor
    }

    pub fn reservations(&self) -> Reservations {
        self.job.resolved.reservations
    }

    pub(super) fn refusal(&self) -> Error<R::Refusal> {
        self.job.refusal()
    }
}

/// Collects scripted input IDs against the band's input reservation.
/// History owns the separate count of generated IDs.
pub struct InputSink {
    limit: InputLimit,
    ids: Vec<u32>,
}

impl InputSink {
    pub(super) fn new(limit: InputLimit) -> Self {
        Self {
            limit,
            ids: Vec::new(),
        }
    }

    pub fn extend<E>(&mut self, ids: &[u32]) -> std::result::Result<(), Error<E>> {
        if ids.len() > self.limit.ids() - self.ids.len() {
            return Err(Error::InvalidRules("scripted input length"));
        }
        if ids.iter().any(|&id| id >= VOCAB_SIZE) {
            return Err(Error::InvalidRules("scripted input ID"));
        }
        self.ids.extend_from_slice(ids);
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    pub fn into_ids<E>(self) -> std::result::Result<Vec<u32>, Error<E>> {
        if self.ids.is_empty() || matches!(self.limit, InputLimit::Exact(n) if self.ids.len() != n)
        {
            return Err(Error::InvalidRules("initial input length"));
        }
        Ok(self.ids)
    }
}

/// The complete payload after the thinking close and before the stop.
pub enum TurnInput<'a> {
    Answer(&'a str),
    Call(&'a DecodedCall<'a>),
}

/// Parsed generated call. Fields use the existing typed guard values with
/// the generated history's aggregate limits.
pub struct DecodedCall<'a> {
    pub(super) ids: &'a [u32],
    pub(super) name: BoundedString<32>,
    pub(super) fields: Vec<crate::Field>,
}

impl DecodedCall<'_> {
    pub fn ids(&self) -> &[u32] {
        self.ids
    }

    pub fn name(&self) -> &str {
        self.name.as_str()
    }

    pub fn fields(&self) -> &[crate::Field] {
        &self.fields
    }
}

/// A completed checker decision or the exact scripted continuation.
pub enum Turn<S> {
    Fail,
    Pass,
    Reply { ids: Vec<u32>, state: S },
}

/// A genuine terminal model result, worth zero or F respectively.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    Fail,
    Pass,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkLimits {
    pub words: u32,
    pub swap_entries: usize,
    pub arithmetic_cells: Option<usize>,
    pub scalar_visits: Option<u32>,
}

impl WorkLimits {
    pub fn for_family(family: u64) -> Self {
        if family < 4 {
            Self {
                words: 1 << 17,
                swap_entries: 1 << 17,
                arithmetic_cells: None,
                scalar_visits: None,
            }
        } else {
            Self {
                words: 256,
                swap_entries: 256,
                arithmetic_cells: Some(1 << 16),
                scalar_visits: Some(1 << 20),
            }
        }
    }
}

/// Build-only draw usage. Words accumulate. Swap entries measure the peak
/// number of occupied slots, including consumed slots, in the sparse shuffle.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DrawUsage {
    pub words: u32,
    pub swap_entries: usize,
}

/// Local high-water marks and work within one phase. Spec 12 §6 defines cells and
/// visits over the reference algorithm, independent of host representation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StageUsage {
    pub arithmetic_cells: usize,
    pub scalar_visits: u32,
    pub input_ids: usize,
    pub output_ids: usize,
    pub decoded_bytes: usize,
    pub turns: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BuildUsage {
    pub draws: DrawUsage,
    pub stage: StageUsage,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counters {
    pub build: BuildUsage,
    pub check: StageUsage,
}

/// Decodes a complete ordinary span into strict UTF-8 within `remaining`.
pub trait SpanDecoder {
    fn decode_span(&self, ids: &[u32], remaining: usize) -> nacre_text::Result<String>;
}

impl SpanDecoder for nacre_text::Tokenizer {
    fn decode_span(&self, ids: &[u32], remaining: usize) -> nacre_text::Result<String> {
        self.decode_ordinary_bounded(ids, remaining)
    }
}

#[cfg(test)]
pub(super) mod test_support {
    use nacre_codec::{List, exam::Row};
    use nacre_rules::{
        ParameterTable, PoolCommitments,
        outcome::{
            FamilyClass, FamilyNotImplemented, GenerationKey, OutcomeDraw, Plan, Registry, Schedule,
        },
    };

    use super::*;
    use crate::{DrawReceipt, QUOTAS};

    // Test binding to the existing rules dev-dependency. The fixtures exercise
    // shadow schedules and pass in an independently reserved work allowance.
    pub(in crate::families) struct RuleJobs {
        schedule: Schedule,
        seed: Hash,
        build_unit: u128,
        check_unit: u128,
        reserved_build: u128,
        reserved_check: u128,
    }

    impl RuleJobs {
        pub(in crate::families) fn new(
            registry: &Registry,
            draw: &OutcomeDraw,
            base: &DrawReceipt,
            frozen: &Plan,
            parameters: &ParameterTable,
            work_reserved: [u128; 2],
        ) -> Result<Self, Self> {
            if !parameters.outcome_enabled() {
                return Err(Error::InvalidRules("policy-1 parameters"));
            }
            registry
                .check_generator_one_classes()
                .map_err(|_| Error::InvalidRules("generated family class"))?;
            let mut pool = include_bytes!("../../../nacre-rules/tests/fixtures/pool.nbe").to_vec();
            pool[0] = 3;
            pool[3] = 1;
            pool.extend(
                registry
                    .encode_extension()
                    .map_err(|_| Error::InvalidRules("registry"))?,
            );
            let suites = include_bytes!("../../../nacre-rules/tests/fixtures/suites.nbe");
            PoolCommitments::from_policy1_raw(&pool, suites, registry)
                .map_err(|_| Error::InvalidRules("Pool registry"))?;

            draw.verify(base, frozen)
                .map_err(|_| Error::InvalidCommitment("outcome Draw binding"))?;
            let schedule = frozen
                .schedule(registry)
                .map_err(|_| Error::InvalidRules("outcome schedule"))?;
            let parameter = |name| parameters.value(5, name).ok_or(Error::InvalidRules(name));
            let [reserved_build, reserved_check] = work_reserved;
            Ok(Self {
                schedule,
                seed: base.seed,
                build_unit: parameter("OutcomeBuild")?,
                check_unit: parameter("OutcomeCheck")?,
                reserved_build,
                reserved_check,
            })
        }

        pub(in crate::families) fn schedule(&self) -> &Schedule {
            &self.schedule
        }
    }

    impl JobSource for RuleJobs {
        type Key = GenerationKey;
        type Refusal = FamilyNotImplemented;

        fn resolve(&self, position: u64) -> Result<ResolvedJob<Self::Key>, Self> {
            let key = self
                .schedule
                .job(self.seed, position)
                .map_err(|_| Error::InvalidCommitment("generated position"))?;
            let bands = self.schedule.bands();
            let band = bands[bands.partition_point(|band| band.first() <= position) - 1];
            let factor = band.factor();
            let input = match band.family().class {
                FamilyClass::Short => InputLimit::AtMost(band.input_ids()),
                FamilyClass::Retrieval => InputLimit::Exact(band.input_ids()),
            };
            let work = |unit: u128, limit| {
                unit.checked_mul(u128::from(factor))
                    .filter(|&required| required <= limit)
                    .ok_or(Error::InvalidRules("outcome work reservation"))
            };
            Ok(ResolvedJob {
                key,
                seed: key.seed,
                family: key.family,
                generator: key.generator,
                level: key.level,
                factor,
                ordinal: key.ordinal,
                reservations: Reservations {
                    input,
                    output_ids: band.output_ids(),
                    decoded_bytes: band.decoded_bytes(),
                    build_work: work(self.build_unit, self.reserved_build)?,
                    check_work: work(self.check_unit, self.reserved_check)?,
                },
            })
        }

        fn family_not_implemented(id: u64, generator: u16) -> FamilyNotImplemented {
            FamilyNotImplemented { id, generator }
        }

        fn word(key: &GenerationKey, stream: u8, index: u32) -> Hash {
            key.word(stream, index).expect("scheduled generation level")
        }

        fn pick(
            key: &GenerationKey,
            stream: u8,
            index: u32,
            n: u64,
        ) -> std::result::Result<u32, nacre_codec::Error> {
            key.pick(stream, index, n)
        }
    }

    pub(in crate::families) fn base_receipt(seed: Hash) -> DrawReceipt {
        let mut rows = Vec::new();
        for (kind, quota) in QUOTAS.into_iter().enumerate() {
            for i in 0..quota {
                let mut family = [0; 32];
                family[..8].copy_from_slice(&(rows.len() as u64).to_le_bytes());
                let mut problem = family;
                problem[31] = 1;
                rows.push(Row {
                    kind: kind as u8,
                    i,
                    family,
                    problem,
                    start: 0,
                });
            }
        }
        DrawReceipt {
            seed,
            pool: [1; 32],
            rows: List::new(rows).unwrap(),
        }
    }

    pub(in crate::families) fn shadow_registry() -> Registry {
        let mut families = Registry::launch().families().to_vec();
        for family in &mut families {
            family.enabled = true;
        }
        Registry::new(families).unwrap()
    }

    pub(in crate::families) fn shadow_jobs(registry: &Registry, scale: u32, level: u8) -> RuleJobs {
        let base = base_receipt([7; 32]);
        let plan = Plan::new(registry, scale, vec![level; registry.families().len()]).unwrap();
        let draw = OutcomeDraw {
            base: base.clone(),
            plan: plan.clone(),
        };
        RuleJobs::new(
            registry,
            &draw,
            &base,
            &plan,
            &ParameterTable::active(),
            [u128::MAX; 2],
        )
        .unwrap()
    }

    pub(in crate::families) struct NoDecoder;

    impl SpanDecoder for NoDecoder {
        fn decode_span(&self, _: &[u32], _: usize) -> nacre_text::Result<String> {
            panic!("unimplemented helpers must not decode")
        }
    }

    pub(in crate::families) fn with_job(test: impl FnOnce(&Job<RuleJobs>)) {
        let registry = shadow_registry();
        let source = shadow_jobs(&registry, 1, 0);
        let job = Job::validate(&source, DRAW_ROWS as u64, GENERATED_KIND, 0).unwrap();
        test(&job);
    }
}
