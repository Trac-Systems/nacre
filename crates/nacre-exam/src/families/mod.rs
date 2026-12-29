//! Policy-1 generated exam dispatch. The prepared ledger uses policy 0.

mod api;
pub mod history;
mod math;
mod notation;
mod stream;
mod typed;

pub use api::{
    BuildUsage, Counters, DecodedCall, DrawUsage, Error, GENERATED_KIND, InputLimit, InputSink,
    Job, JobContext, JobSource, Reservations, ResolvedJob, Result, SpanDecoder, StageUsage, Turn,
    TurnInput, Verdict, WorkLimits,
};
pub use math::{REDUCTION_SCRATCH_CELLS, Signed};
#[cfg(test)]
pub use notation::answer_witness;
pub use notation::{SpaceId, check_tokenizer_mapping};
#[cfg(test)]
pub use stream::Draw;
pub use stream::Streams;

// A family module replaces its invocation with its own typed state and functions.
#[allow(unused_macros)] // Each family module replaces its invocation independently.
macro_rules! refusing_family {
    () => {
        use super::{InputSink, Job, JobContext, JobSource, Result, StageUsage, Streams, Turn, TurnInput};
        #[cfg(test)]
        use super::{BuildUsage, SpaceId, notation::fixture_space};

        pub(super) struct State;

        pub(super) fn build<R: JobSource>(
            job: &Job<R>,
            _streams: &mut Streams<'_, R>,
            _input: &mut InputSink,
            _usage: &mut StageUsage,
        ) -> Result<State, R> {
            Err(job.refusal())
        }

        pub(super) fn check_turn<R: JobSource>(
            job: &JobContext<'_, R>,
            _state: State,
            _input: TurnInput<'_>,
            _usage: &mut StageUsage,
        ) -> Result<Turn<State>, R> {
            Err(job.refusal())
        }

        #[cfg(test)]
        pub(super) fn witness<R: JobSource>(
            job: &Job<R>,
            _space: SpaceId,
            _usage: &mut BuildUsage,
        ) -> Result<Vec<u32>, R> {
            Err(job.refusal())
        }
        #[cfg(test)]
        #[test]
        fn refuses_with_the_registered_family_and_version() {
            super::api::test_support::with_job(|job| {
                let mut usage = StageUsage::default();
                let mut streams = Streams::new(job);
                let mut input = InputSink::new(job.resolved().reservations.input);
                let expected = job.refusal();

                let built = build(job, &mut streams, &mut input, &mut usage);
                let checked = check_turn(&job.context(), State, TurnInput::Answer(""), &mut usage);
                assert!(matches!(built, Err(error) if error == expected));
                assert!(matches!(checked, Err(error) if error == expected));
                assert_eq!(witness(job, fixture_space(), &mut BuildUsage::default()), Err(expected));
                assert!(input.is_empty());
                assert_eq!(usage, StageUsage::default());
                assert_eq!(streams.usage(), super::DrawUsage::default());
            });
        }

    };
}

mod algebra;
mod arrays;
mod balances;
mod calendar;
mod calls;
mod discrete;
mod geometry;
mod intervals;
mod moments;
mod optima;
mod postfix;
mod proofs;
mod quantities;
mod relations;
mod retrieval;
mod strings;
mod symbols;
mod vectors;

#[cfg(test)]
mod cross_tests;
#[cfg(test)]
mod integration_tests;
#[cfg(test)]
mod meter_tests;

/// The transient state for one independently reconstructed endpoint.
pub struct Attempt<'a, R: JobSource> {
    context: JobContext<'a, R>,
    state: FamilyState,
}

macro_rules! generator_one {
    ($($module:ident $state:ident => $first:literal $(| $other:literal)*),* $(,)?) => {
        enum FamilyState {
            $($state($module::State)),*
        }

        /// Reconstruct and render the initial input for an endpoint.
        pub fn build<'a, R: JobSource>(
            job: &'a Job<R>,
            usage: &mut BuildUsage,
        ) -> Result<(Vec<u32>, Attempt<'a, R>), R> {
            let metadata = job.resolved();
            if metadata.generator != 1 {
                return Err(job.refusal());
            }
            let mut streams = Streams::new(job);
            let mut input = InputSink::new(metadata.reservations.input);
            let state = match metadata.family {
                $($first $(| $other)* => $module::build(job, &mut streams, &mut input, &mut usage.stage)
                    .map(FamilyState::$state),)*
                _ => return Err(job.refusal()),
            };
            usage.draws = streams.usage();
            let state = state?;
            let ids = input.into_ids()?;
            usage.stage.input_ids = ids.len();
            Ok((ids, Attempt { context: job.context(), state }))
        }

        impl<R: JobSource> Attempt<'_, R> {
            /// Check one complete turn. The history driver owns all framing
            /// and aggregate allowances across the endpoint.
            pub fn check_turn(self, input: TurnInput<'_>, usage: &mut StageUsage) -> Result<Turn<Self>, R> {
                let Self { context, state } = self;
                match state {
                    $(FamilyState::$state(state) => {
                        let outcome = $module::check_turn(&context, state, input, usage)?;
                        Ok(match outcome {
                            Turn::Fail => Turn::Fail,
                            Turn::Pass => Turn::Pass,
                            Turn::Reply { ids, state } => Turn::Reply {
                                ids,
                                state: Self { context, state: FamilyState::$state(state) },
                            },
                        })
                    },)*
                }
            }
        }

        /// Construct a successful history for tests with a pinned space ID.
        #[cfg(test)]
        pub fn witness<R: JobSource>(
            job: &Job<R>,
            space: SpaceId,
            usage: &mut BuildUsage,
        ) -> Result<Vec<u32>, R> {
            let metadata = job.resolved();
            if metadata.generator != 1 {
                return Err(job.refusal());
            }
            match metadata.family {
                $($first $(| $other)* => $module::witness(job, space, usage),)*
                _ => Err(job.refusal()),
            }
        }

        #[cfg(test)]
        const FAMILY_IDS: &[u64] = &[$($first, $($other,)*)*];


    };
}

generator_one! {
    vectors Vectors => 0 | 30,
    postfix Postfix => 1,
    calls Calls => 2,
    retrieval Retrieval => 3,
    algebra Algebra => 4 | 5,
    moments Moments => 6 | 31,
    geometry Geometry => 7 | 28,
    proofs Proofs => 8 | 9,
    optima Optima => 10 | 11,
    relations Relations => 12 | 13,
    quantities Quantities => 14 | 15,
    symbols Symbols => 16 | 17,
    strings Strings => 18 | 22,
    balances Balances => 19 | 20,
    intervals Intervals => 21 | 24,
    calendar Calendar => 23,
    discrete Discrete => 25 | 29,
    arrays Arrays => 26 | 27,
}

#[cfg(test)]
mod tests {
    use nacre_codec::{Decode, Encode, exam::DRAW_ROWS};
    use nacre_rules::{
        ParameterTable, PoolCommitments,
        outcome::{
            self, FamilyClass, FamilyNotImplemented, GenerationKey, OutcomeDraw, Plan, Registry,
        },
    };

    use super::{
        api::test_support::{RuleJobs, base_receipt, shadow_jobs, shadow_registry},
        *,
    };

    struct InputOverride<'a>(&'a RuleJobs, InputLimit);

    impl JobSource for InputOverride<'_> {
        type Key = GenerationKey;
        type Refusal = FamilyNotImplemented;

        fn resolve(&self, position: u64) -> Result<ResolvedJob<Self::Key>, Self> {
            let mut resolved = self.0.resolve(position)?;
            resolved.reservations.input = self.1;
            Ok(resolved)
        }

        fn family_not_implemented(family: u64, generator: u16) -> Self::Refusal {
            RuleJobs::family_not_implemented(family, generator)
        }

        fn word(key: &Self::Key, stream: u8, index: u32) -> nacre_codec::Hash {
            RuleJobs::word(key, stream, index)
        }

        fn pick(
            key: &Self::Key,
            stream: u8,
            index: u32,
            n: u64,
        ) -> std::result::Result<u32, nacre_codec::Error> {
            RuleJobs::pick(key, stream, index, n)
        }
    }

    #[test]
    fn shadow_binding_rejects_reversed_generator_one_classes() {
        for (family, class) in [(0, FamilyClass::Retrieval), (3, FamilyClass::Short)] {
            let mut families = shadow_registry().families().to_vec();
            families[family].class = class;
            let registry = Registry::new(families).unwrap();
            let base = base_receipt([7; 32]);
            let plan = Plan::new(&registry, 1, vec![0; registry.families().len()]).unwrap();
            let draw = OutcomeDraw {
                base: base.clone(),
                plan: plan.clone(),
            };
            assert!(
                matches!(
                    RuleJobs::new(
                        &registry,
                        &draw,
                        &base,
                        &plan,
                        &ParameterTable::active(),
                        [u128::MAX; 2]
                    ),
                    Err(Error::InvalidRules("generated family class"))
                ),
                "family {family}"
            );
        }
    }

    #[test]
    fn job_rejects_reversed_generator_one_classes_from_an_adapter() {
        let source = shadow_jobs(&shadow_registry(), 1, 0);
        for (family, input) in [(0, InputLimit::Exact(8192)), (3, InputLimit::AtMost(512))] {
            let band = source
                .schedule()
                .bands()
                .iter()
                .find(|band| band.family().id == family)
                .unwrap();
            assert!(
                matches!(
                    Job::validate(
                        &InputOverride(&source, input),
                        band.first(),
                        GENERATED_KIND,
                        0
                    ),
                    Err(Error::InvalidRules("generated family class"))
                ),
                "family {family}"
            );
        }
    }

    #[test]
    fn generator_one_dispatch_covers_the_launch_roster_once() {
        let registry = Registry::launch();
        let mut ids = FAMILY_IDS.to_vec();
        ids.sort_unstable();
        assert_eq!(
            ids,
            registry
                .families()
                .iter()
                .map(|family| family.id)
                .collect::<Vec<_>>()
        );

        let registry = shadow_registry();
        let source = shadow_jobs(&registry, 1, 0);
        for band in source.schedule().bands() {
            let job = Job::validate(&source, band.first(), GENERATED_KIND, 0).unwrap();
            let family = band.family();
            let expected = Error::FamilyNotImplemented(FamilyNotImplemented {
                id: family.id,
                generator: family.generator,
            });
            assert_eq!(job.resolved().family, family.id);
            let mut usage = BuildUsage::default();
            // The individual family modules check refusal until their shell
            // is replaced. This assertion also accepts a populated route.
            if let Err(error) = build(&job, &mut usage) {
                assert_eq!(error, expected);
                assert_eq!(usage, BuildUsage::default());
            }
        }
    }

    #[test]
    fn unsupported_generator_and_unrouted_family_keep_a_refusal() {
        let mut families = shadow_registry().families().to_vec();
        families[0].generator = 2;
        families.push(outcome::Family {
            id: 32,
            generator: 1,
            ..families[0]
        });
        let source = shadow_jobs(&Registry::new(families).unwrap(), 1, 0);
        for &band in [
            source.schedule().bands().first().unwrap(),
            source.schedule().bands().last().unwrap(),
        ] {
            let job = Job::validate(&source, band.first(), GENERATED_KIND, 0).unwrap();
            let expected = outcome::generate(job.resolved().key).unwrap_err();
            assert_eq!(outcome::check(job.resolved().key, &[]), Err(expected));
            let mut usage = BuildUsage::default();
            assert!(
                matches!(build(&job, &mut usage), Err(Error::FamilyNotImplemented(refusal)) if refusal == expected)
            );
            assert_eq!(
                witness(&job, notation::fixture_space(), &mut usage),
                Err(Error::FamilyNotImplemented(expected))
            );
            assert_eq!(usage, BuildUsage::default());
        }
    }

    #[test]
    fn job_uses_band_metadata_and_checks_claims() {
        let registry = shadow_registry();
        for level in 0..=7 {
            let source = shadow_jobs(&registry, 2, level);
            for &band in source.schedule().bands() {
                let ordinal = band.quota() - 1;
                let position = band.first() + u64::from(ordinal);
                let job = Job::validate(&source, position, GENERATED_KIND, ordinal).unwrap();
                let part = job.resolved();
                assert_eq!(job.position(), position);
                assert_eq!(part.seed, [7; 32]);
                assert_eq!(
                    part.key,
                    source.schedule().job(part.seed, position).unwrap()
                );
                assert_eq!(part.level, band.level());
                assert_eq!(part.factor, band.factor());
                assert_eq!(part.ordinal, ordinal);
                assert_eq!(part.reservations.input.ids(), band.input_ids());
                assert_eq!(
                    matches!(part.reservations.input, InputLimit::Exact(_)),
                    part.family == 3
                );
                assert_eq!(part.reservations.output_ids, band.output_ids());
                assert_eq!(part.reservations.decoded_bytes, band.decoded_bytes());
                assert_eq!(
                    part.reservations.build_work,
                    134_217_728 * u128::from(band.factor())
                );
                assert_eq!(part.reservations.check_work, part.reservations.build_work);
                assert!(matches!(
                    Job::validate(&source, position, GENERATED_KIND, ordinal + 1),
                    Err(Error::InvalidCommitment("generated ordinal"))
                ));
            }
            assert!(matches!(
                Job::validate(&source, source.schedule().rows(), GENERATED_KIND, 0),
                Err(Error::InvalidCommitment("generated position"))
            ));
            for (position, kind) in [
                (DRAW_ROWS as u64 - 1, GENERATED_KIND),
                (DRAW_ROWS as u64, 24),
            ] {
                assert!(matches!(
                    Job::validate(&source, position, kind, 0),
                    Err(Error::InvalidCommitment("generated kind or position"))
                ));
            }
        }
    }

    #[test]
    fn policy_zero_receipts_and_pool_keep_the_existing_path() {
        let base = base_receipt([7; 32]);
        let raw = base.encode_to_vec();
        assert_eq!(raw.len(), crate::DRAW_BYTES);
        assert_eq!(&raw[..2], &1u16.to_le_bytes());
        assert_eq!(crate::DrawReceipt::decode_exact(&raw).unwrap(), base);

        let pool = include_bytes!("../../../nacre-rules/tests/fixtures/pool.nbe");
        let suites = include_bytes!("../../../nacre-rules/tests/fixtures/suites.nbe");
        assert_eq!(PoolCommitments::from_raw(pool, suites).unwrap().policy(), 0);

        let registry = shadow_registry();
        let plan = Plan::initial(&registry);
        let draw = OutcomeDraw {
            base: base.clone(),
            plan: plan.clone(),
        };
        assert!(matches!(
            RuleJobs::new(
                &registry,
                &draw,
                &base,
                &plan,
                &ParameterTable::default(),
                [u128::MAX; 2]
            ),
            Err(Error::InvalidRules("policy-1 parameters"))
        ));
        assert_eq!(
            shadow_jobs(&registry, 0, 7).schedule().rows(),
            DRAW_ROWS as u64
        );
    }

    #[test]
    fn draw_binding_precedes_building() {
        let registry = shadow_registry();
        let base = base_receipt([7; 32]);
        let plan = Plan::new(&registry, 1, vec![0; registry.families().len()]).unwrap();
        let mut draw = OutcomeDraw {
            base: base.clone(),
            plan: plan.clone(),
        };
        let parameters = ParameterTable::active();
        draw.base.seed[0] ^= 1;
        assert!(matches!(
            RuleJobs::new(&registry, &draw, &base, &plan, &parameters, [u128::MAX; 2]),
            Err(Error::InvalidCommitment("outcome Draw binding"))
        ));
    }

    #[test]
    fn full_build_and_check_work_is_required_at_every_band() {
        let registry = shadow_registry();
        let base = base_receipt([7; 32]);
        let parameters = ParameterTable::active();
        let unit = 134_217_728;
        assert_eq!(parameters.value(5, "OutcomeBuild"), Some(unit));
        assert_eq!(parameters.value(5, "OutcomeCheck"), Some(unit));

        for (level, factor) in (0..=7).zip([1, 2, 4, 8, 16, 32, 64, 126]) {
            let plan = Plan::new(&registry, 2, vec![level; registry.families().len()]).unwrap();
            let draw = OutcomeDraw {
                base: base.clone(),
                plan: plan.clone(),
            };
            let schedule = plan.schedule(&registry).unwrap();
            let band = schedule
                .bands()
                .iter()
                .find(|band| band.family().id == 1 && band.level() == level)
                .unwrap();
            let required = unit * factor;
            for available in required - 1..=required + 1 {
                for (phase, reserved) in [
                    ("build", [available, required]),
                    ("check", [required, available]),
                ] {
                    let source =
                        RuleJobs::new(&registry, &draw, &base, &plan, &parameters, reserved)
                            .unwrap();
                    let validated = Job::validate(&source, band.first(), GENERATED_KIND, 0);
                    let observed = validated.map(|job| {
                        let resolved = job.resolved();
                        assert_eq!(resolved.level, level);
                        [
                            resolved.reservations.build_work,
                            resolved.reservations.check_work,
                        ]
                    });
                    let expected = if available < required {
                        Err(Error::InvalidRules("outcome work reservation"))
                    } else {
                        Ok([required; 2])
                    };
                    assert_eq!(observed, expected, "e={level}, {phase} work={available}");
                }
            }
        }
    }

    #[test]
    fn generated_job_context_reservation_checks_the_total_at_t() {
        let source = shadow_jobs(&shadow_registry(), 1, 0);
        let band = source.schedule().bands()[0];
        for (total, fits) in [(1_048_575, true), (1_048_576, true), (1_048_577, false)] {
            let input = InputLimit::AtMost(total - band.output_ids());
            let validated = Job::validate(
                &InputOverride(&source, input),
                band.first(),
                GENERATED_KIND,
                0,
            );
            if fits {
                let reservations = validated.unwrap().resolved().reservations;
                assert_eq!(reservations.input.ids() + reservations.output_ids, total);
            } else {
                assert!(
                    matches!(
                        validated,
                        Err(Error::InvalidRules("generated reservations"))
                    ),
                    "context total {total}"
                );
            }
        }
    }

    #[test]
    fn scripted_input_sink_checks_limits_before_copying() {
        let registry = shadow_registry();
        let source = shadow_jobs(&registry, 2, 7);
        for &band in source
            .schedule()
            .bands()
            .iter()
            .filter(|band| band.level() == 7)
        {
            let job = Job::validate(&source, band.first(), GENERATED_KIND, 0).unwrap();
            let limit = job.resolved().reservations.input;
            let ids = vec![nacre_text::THINK_OPEN; limit.ids() - 1];
            let mut sink = InputSink::new(limit);
            sink.extend::<FamilyNotImplemented>(&ids).unwrap();
            assert_eq!(
                sink.extend::<FamilyNotImplemented>(&[nacre_text::VOCAB_SIZE]),
                Err(Error::InvalidRules("scripted input ID"))
            );
            assert_eq!(sink.len(), limit.ids() - 1);
            sink.extend::<FamilyNotImplemented>(&[nacre_text::THINK_OPEN])
                .unwrap();
            assert_eq!(
                sink.extend::<FamilyNotImplemented>(&[nacre_text::THINK_OPEN]),
                Err(Error::InvalidRules("scripted input length"))
            );
            assert_eq!(
                sink.into_ids::<FamilyNotImplemented>().unwrap().len(),
                limit.ids()
            );

            let mut short = InputSink::new(limit);
            short.extend::<FamilyNotImplemented>(&ids).unwrap();
            match limit {
                InputLimit::Exact(_) => assert_eq!(
                    short.into_ids::<FamilyNotImplemented>(),
                    Err(Error::InvalidRules("initial input length"))
                ),
                InputLimit::AtMost(_) => assert_eq!(
                    short.into_ids::<FamilyNotImplemented>().unwrap().len(),
                    limit.ids() - 1
                ),
            }
        }
    }
}
