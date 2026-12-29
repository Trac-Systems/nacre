#[path = "../src/agent/provider.rs"]
mod provider;

use std::{collections::VecDeque, num::NonZeroUsize};

use nacre_crypto::Net;
use nacre_edit::{Limits, Origin, Recipe};
use provider::*;

const ENDPOINT: &str = "https://provider.invalid/v1/isolated";
const MODELS: [&str; 4] = ["fixture-d", "fixture-a", "fixture-c", "fixture-b"];
const REQUEST: &[u8] = b"private fixture request";
const RESPONSE: &[u8] = b"private fixture response";
const PAYMENT: Payment = Payment {
    account: [4; 32],
    key_id: 2,
    currency: [5; 32],
};
const DEMAND: Demand = Demand {
    response_bytes: RESPONSE.len() as u64,
    input_tokens: 3,
    output_tokens: 4,
    millis: 7,
    money: 11,
};
const SLACK: Budget = Budget([u128::MAX; 6]);

fn profile(model_id: &str) -> Profile<'_> {
    Profile {
        vendor: Vendor::Approved,
        model_id,
        endpoint: ENDPOINT,
    }
}

fn job() -> Job {
    Job {
        id: [1; 32],
        principal: [2; 32],
        grant: [3; 32],
        net: Net::new(1, 2).unwrap(),
    }
}

fn binding(profile: Profile<'_>) -> Binding<'_> {
    Binding {
        job: job(),
        profile,
    }
}

fn approval(binding: Binding<'_>, ceiling: Budget) -> Approval<'_> {
    Approval {
        consent: Some(Consent {
            binding,
            expires_ms: 20_000,
        }),
        cost: Some(CostAuthority {
            binding,
            payment: PAYMENT,
            expires_ms: 20_000,
            ceiling,
        }),
    }
}

fn review<'a>(ids: &[&'a str], expected: usize, limits: Limits) -> Result<Roster<'a>, Error> {
    Roster::review(
        NonZeroUsize::new(expected).unwrap(),
        &ids.iter().copied().map(profile).collect::<Vec<_>>(),
        limits,
    )
}

fn open<'a>(roster: &Roster<'_>, binding: Binding<'a>, terms: Approval<'_>) -> Run<'a> {
    Run::open(
        Some(roster),
        binding.job,
        Program::Model(binding.profile),
        PAYMENT,
        terms,
        0,
    )
    .unwrap()
}

fn run<'a>(roster: &Roster<'_>, profile: Profile<'a>) -> (Run<'a>, Approval<'a>) {
    let binding = binding(profile);
    let terms = approval(binding, SLACK);
    (open(roster, binding, terms), terms)
}

#[derive(Clone, Copy)]
struct Answer<'a> {
    id: Option<&'a str>,
    profile: Option<Profile<'a>>,
    attempt: Option<Attempt>,
    route: Route,
    completed: bool,
    reached: Demand,
}

fn answer(id: &str) -> Answer<'_> {
    Answer {
        id: Some(id),
        profile: None,
        attempt: None,
        route: Route::Direct,
        completed: true,
        reached: DEMAND,
    }
}

/// All requests stay in this queue. Any attempt to use an unexpected route
/// counts as an external connection attempt and fails inside the double.
struct Double<'a> {
    binding: Binding<'a>,
    route: Route,
    queue: VecDeque<Option<Answer<'a>>>,
    reservations: Vec<Attempt>,
    exchanges: usize,
    external_connections: usize,
    refuse_reservation: bool,
}

impl<'a> Double<'a> {
    fn new(binding: Binding<'a>, answers: impl IntoIterator<Item = Option<Answer<'a>>>) -> Self {
        Self {
            binding,
            route: Route::Direct,
            queue: answers.into_iter().collect(),
            reservations: Vec::new(),
            exchanges: 0,
            external_connections: 0,
            refuse_reservation: false,
        }
    }

    fn assert_calls(&self, count: usize) {
        assert_eq!(self.reservations.len(), count);
        assert_eq!(self.exchanges, count);
        assert_eq!(self.external_connections, 0);
    }
}

impl Transport for Double<'_> {
    type Permit = Attempt;

    fn route(&self, _: Profile<'_>) -> Route {
        self.route
    }

    fn reserve(
        &mut self,
        attempt: Attempt,
        binding: Binding<'_>,
        payment: Payment,
        upper: Budget,
    ) -> Result<Self::Permit, Error> {
        if self.refuse_reservation {
            return Err(Error::Unavailable);
        }
        assert!(binding == self.binding);
        assert!(payment == PAYMENT);
        assert_eq!(upper.0[0], 1);
        assert_eq!(attempt.number as usize, self.reservations.len() + 1);
        self.reservations.push(attempt);
        Ok(attempt)
    }

    fn exchange(&mut self, permit: Self::Permit, exchange: Exchange<'_>) -> Option<Reply<'_>> {
        self.exchanges += 1;
        if self.route != Route::Direct || exchange.binding != self.binding {
            self.external_connections += 1;
            return None;
        }
        assert!(permit == exchange.attempt && Some(&permit) == self.reservations.last());
        assert!(exchange.payment == PAYMENT);
        assert!(matches!(
            exchange.request,
            REQUEST | b"substitute" | b"" | b"x"
        ));
        let answer = self.queue.pop_front().expect("unexpected exchange")?;
        let body = if answer.reached.response_bytes < RESPONSE.len() as u64 {
            &RESPONSE[..answer.reached.response_bytes as usize]
        } else {
            RESPONSE
        };
        // Most tests use exact bounds. Cases that inject inconsistent metering
        // exercise the caller's independent reply validation.
        assert!(exchange.upper.millis <= 20_000);
        Some(Reply {
            profile: answer.profile.unwrap_or(self.binding.profile),
            route: answer.route,
            attempt: answer.attempt.unwrap_or(permit),
            request_id: answer.id,
            body,
            reached: answer.reached,
            completed: answer.completed,
        })
    }
}

fn roster_and_authority() {
    let limits = Limits::production();
    let roster = review(&MODELS, 4, limits).unwrap();
    let rows = [
        "fixture-d",
        "fixture-a",
        "fixture-c",
        "fixture-b",
        "fixture-e",
    ];
    for count in [3, 5] {
        assert_eq!(
            review(&rows[..count], 4, limits).err(),
            Some(Error::RosterSize)
        );
    }
    for model in MODELS {
        let binding = binding(profile(model));
        let terms = approval(binding, SLACK);
        let mut run = open(&roster, binding, terms);
        let mut transport = Double::new(binding, [Some(answer("id-1"))]);
        assert_eq!(
            run.attempt(&mut transport, terms, 0, false, DEMAND, REQUEST),
            Ok(RESPONSE)
        );
        transport.assert_calls(1);
    }
    assert_eq!(
        review(
            &["fixture-d", "fixture-a", "fixture-c", "fixture-d"],
            4,
            limits
        )
        .err(),
        Some(Error::DuplicateApproval)
    );
    let mut duplicates = rows[..4].iter().copied().map(profile).collect::<Vec<_>>();
    duplicates[3] = Profile {
        endpoint: "https://second.invalid/v1",
        ..duplicates[0]
    };
    assert_eq!(
        Roster::review(NonZeroUsize::new(4).unwrap(), &duplicates, limits).err(),
        Some(Error::DuplicateApproval)
    );

    let exact = profile(MODELS[0]);
    let binding = binding(exact);
    let terms = approval(binding, SLACK);
    let mut transport = Double::new(binding, []);
    assert_eq!(
        Run::open(None, job(), Program::Model(exact), PAYMENT, terms, 0).err(),
        Some(Error::Unavailable)
    );
    assert_eq!(
        Run::open(Some(&roster), job(), Program::Script, PAYMENT, terms, 0).err(),
        Some(Error::Script)
    );
    for (profile, expected) in [
        (profile("fixture-D"), Error::Model),
        (profile("fixture-d-latest"), Error::Model),
        (profile("fixture-e"), Error::Model),
        (
            Profile {
                endpoint: "https://provider.invalid/v1/isolated/",
                ..exact
            },
            Error::Destination,
        ),
        (
            Profile {
                endpoint: "https://second.invalid/v1/isolated",
                ..exact
            },
            Error::Destination,
        ),
        (
            Profile {
                vendor: Vendor::Other,
                ..exact
            },
            Error::Vendor,
        ),
        (
            Profile {
                vendor: Vendor::OpenAi,
                ..exact
            },
            Error::Vendor,
        ),
        (
            Profile {
                vendor: Vendor::Anthropic,
                ..exact
            },
            Error::Vendor,
        ),
    ] {
        assert_eq!(
            Run::open(
                Some(&roster),
                job(),
                Program::Model(profile),
                PAYMENT,
                terms,
                0
            )
            .err(),
            Some(expected)
        );
    }

    for (endpoint, error) in [
        ("https://api.openai.com/v1", Error::Vendor),
        ("https://API.Anthropic.COM./v1", Error::Vendor),
        (
            "https://proxy.provider.invalid@api.openai.com/v1",
            Error::Destination,
        ),
        ("https://provider.invalid:65536/v1", Error::Destination),
        (
            "https://provider.invalid:443/v1#alternate",
            Error::Destination,
        ),
        ("http://provider.invalid/v1", Error::Destination),
        ("//provider.invalid/v1", Error::Destination),
    ] {
        assert_eq!(
            Roster::review(
                NonZeroUsize::new(1).unwrap(),
                &[Profile { endpoint, ..exact }],
                limits
            )
            .err(),
            Some(error),
            "{endpoint}"
        );
    }

    for changed in [
        Job {
            id: [7; 32],
            ..job()
        },
        Job {
            principal: [7; 32],
            ..job()
        },
        Job {
            grant: [7; 32],
            ..job()
        },
        Job {
            net: Net::new(3, 4).unwrap(),
            ..job()
        },
    ] {
        assert_eq!(
            Run::open(
                Some(&roster),
                changed,
                Program::Model(exact),
                PAYMENT,
                terms,
                0
            )
            .err(),
            Some(Error::Consent)
        );
        let changed_consent = Some(Consent {
            binding: Binding {
                job: changed,
                ..binding
            },
            ..terms.consent.unwrap()
        });
        assert_eq!(
            Run::open(
                Some(&roster),
                changed,
                Program::Model(exact),
                PAYMENT,
                Approval {
                    consent: changed_consent,
                    ..terms
                },
                0
            )
            .err(),
            Some(Error::CostAuthority)
        );
    }
    for payment in [
        Payment {
            account: [7; 32],
            ..PAYMENT
        },
        Payment {
            key_id: 7,
            ..PAYMENT
        },
        Payment {
            currency: [7; 32],
            ..PAYMENT
        },
    ] {
        assert_eq!(
            Run::open(
                Some(&roster),
                job(),
                Program::Model(exact),
                payment,
                terms,
                0
            )
            .err(),
            Some(Error::CostAuthority)
        );
    }
    for (denied, expected) in [
        (
            Approval {
                consent: None,
                ..terms
            },
            Error::Consent,
        ),
        (
            Approval {
                cost: None,
                ..terms
            },
            Error::CostAuthority,
        ),
        (
            Approval {
                cost: Some(CostAuthority {
                    binding: Binding {
                        profile: profile(MODELS[1]),
                        ..binding
                    },
                    ..terms.cost.unwrap()
                }),
                ..terms
            },
            Error::CostAuthority,
        ),
    ] {
        assert_eq!(
            Run::open(
                Some(&roster),
                job(),
                Program::Model(exact),
                PAYMENT,
                denied,
                0
            )
            .err(),
            Some(expected)
        );
        let mut run = open(&roster, binding, terms);
        assert_eq!(
            run.attempt(&mut transport, denied, 0, false, DEMAND, REQUEST),
            Err(expected)
        );
        assert_eq!(run.used(), Budget::default());
    }

    let mut run = open(&roster, binding, terms);
    for (route, error) in [
        (Route::Redirect, Error::Redirect),
        (Route::Proxy, Error::Proxy),
    ] {
        transport.route = route;
        assert_eq!(
            run.attempt(&mut transport, terms, 0, false, DEMAND, REQUEST),
            Err(error)
        );
    }
    assert!(run.attempts().is_empty());
    transport.assert_calls(0);

    let larger = [
        "fixture-a",
        "fixture-b",
        "fixture-c",
        "fixture-d",
        "fixture-e",
        "fixture-f",
        "fixture-g",
        "fixture-h",
    ];
    let roster = review(&larger, larger.len(), limits).unwrap();
    let binding = Binding {
        profile: profile(larger[7]),
        ..binding
    };
    let terms = approval(binding, SLACK);
    let mut run = open(&roster, binding, terms);
    let mut transport = Double::new(binding, [Some(answer("larger-roster-id"))]);
    assert_eq!(
        run.attempt(&mut transport, terms, 0, false, DEMAND, REQUEST),
        Ok(RESPONSE)
    );
    transport.assert_calls(1);
}

fn lineage_and_privacy() {
    let limits = Limits::production();
    let roster = review(&MODELS, 4, limits).unwrap();
    let profile = profile(MODELS[0]);
    let binding = binding(profile);
    let (mut run, terms) = run(&roster, profile);
    let denied = Answer {
        completed: false,
        ..answer("first")
    };
    let mut transport = Double::new(binding, [Some(denied), Some(answer("retry"))]);
    assert_eq!(run.lineage().err(), Some(Error::RequestRecords));
    assert_eq!(
        run.attempt(&mut transport, terms, 0, true, DEMAND, REQUEST),
        Err(Error::Retry)
    );
    transport.refuse_reservation = true;
    assert_eq!(
        run.attempt(&mut transport, terms, 0, false, DEMAND, REQUEST),
        Err(Error::Unavailable)
    );
    assert!(run.attempts().is_empty());
    assert_eq!(run.used(), Budget::default());
    transport.assert_calls(0);
    transport.refuse_reservation = false;

    assert_eq!(
        run.attempt(&mut transport, terms, 0, false, DEMAND, REQUEST),
        Err(Error::ProviderFailed)
    );
    assert_eq!(run.used().0[0], 1);
    let origin = run.lineage().unwrap().inline_origin().unwrap();
    assert_eq!(origin, model_origin(profile.model_id, &["first"]));

    assert_eq!(
        run.attempt(&mut transport, terms, 6, true, DEMAND, REQUEST),
        Err(Error::Clock)
    );
    assert_eq!(
        run.attempt(&mut transport, terms, 7, true, DEMAND, b"substitute"),
        Err(Error::Retry)
    );
    transport.assert_calls(1);
    assert_eq!(
        run.attempt(&mut transport, terms, 7, true, DEMAND, REQUEST),
        Ok(RESPONSE)
    );
    transport.assert_calls(2);
    assert_eq!(run.used().0[0], 2);
    let receipt = run.lineage().unwrap();
    assert!(receipt.binding() == binding);
    assert_eq!(receipt.attempts().len(), 2);
    for (i, record) in receipt.attempts().iter().enumerate() {
        assert!(record.attempt.job == job());
        assert_eq!(record.attempt.number, i as u64 + 1);
        assert_eq!(record.attempt.retry_of, (i == 1).then_some(1));
        assert_eq!(record.reserved.0[0], 1);
        assert_eq!(record.request_hash, *blake3::hash(REQUEST).as_bytes());
        assert_eq!(
            record.response_hash,
            Some(*blake3::hash(RESPONSE).as_bytes())
        );
        assert_eq!(record.reached.unwrap().money, 11);
    }
    let origin = receipt.inline_origin().unwrap();
    assert_eq!(origin, model_origin(profile.model_id, &["first", "retry"]));
    let recipe = fixture_recipe(origin);
    let bytes = recipe.encode(&limits).unwrap();
    for private in [
        REQUEST,
        RESPONSE,
        ENDPOINT.as_bytes(),
        PAYMENT.account.as_slice(),
    ] {
        assert!(!bytes.windows(private.len()).any(|window| window == private));
    }
    let decoded = Recipe::decode(&bytes, &limits).unwrap();
    assert_eq!(receipt.verify_inline(&decoded), Ok(()));
    for (origin, expected) in [
        (model_origin(profile.model_id, &[]), Error::RequestRecords),
        (model_origin(profile.model_id, &["first"]), Error::Lineage),
        (
            model_origin(profile.model_id, &["first", "altered"]),
            Error::Lineage,
        ),
        (
            model_origin(profile.model_id, &["retry", "first"]),
            Error::Lineage,
        ),
        (
            model_origin(profile.model_id, &["first", "retry", "injected"]),
            Error::Lineage,
        ),
        (
            model_origin("fixture-c", &["first", "retry"]),
            Error::Lineage,
        ),
        (
            Origin::Script {
                builder_id: "fixture-script".into(),
            },
            Error::Lineage,
        ),
    ] {
        assert_eq!(
            receipt.verify_inline(&fixture_recipe(origin)),
            Err(expected)
        );
    }
}

fn fixture_recipe(contributor: Origin) -> Recipe {
    Recipe {
        method: "fixture".into(),
        probes: vec![],
        data: vec![],
        optimizer: "none".into(),
        settings: vec![],
        seed: [0; 32],
        contributor,
    }
}

fn model_origin(model_id: &str, ids: &[&str]) -> Origin {
    Origin::Model {
        model_id: model_id.into(),
        requests: ids.iter().map(|id| (*id).into()).collect(),
    }
}

fn failed_responses() {
    let roster = review(&MODELS, 4, Limits::production()).unwrap();
    let exact = profile(MODELS[0]);
    let binding = binding(exact);
    let valid = answer("request-id");
    let attempt = Attempt {
        job: job(),
        number: 1,
        retry_of: None,
    };
    for (reply, error) in [
        (None, Error::Transport),
        (Some(Answer { id: None, ..valid }), Error::MissingRequestId),
        (Some(answer("")), Error::EmptyText),
        (
            Some(Answer {
                route: Route::Redirect,
                ..valid
            }),
            Error::Redirect,
        ),
        (
            Some(Answer {
                route: Route::Proxy,
                ..valid
            }),
            Error::Proxy,
        ),
        (
            Some(Answer {
                profile: Some(profile("fixture-b")),
                ..valid
            }),
            Error::Identity,
        ),
        (
            Some(Answer {
                profile: Some(Profile {
                    vendor: Vendor::Other,
                    ..exact
                }),
                ..valid
            }),
            Error::Identity,
        ),
        (
            Some(Answer {
                profile: Some(Profile {
                    endpoint: "https://second.invalid/",
                    ..exact
                }),
                ..valid
            }),
            Error::Identity,
        ),
        (
            Some(Answer {
                attempt: Some(Attempt {
                    number: 2,
                    ..attempt
                }),
                ..valid
            }),
            Error::Identity,
        ),
        (
            Some(Answer {
                attempt: Some(Attempt {
                    retry_of: Some(1),
                    ..attempt
                }),
                ..valid
            }),
            Error::Identity,
        ),
        (
            Some(Answer {
                attempt: Some(Attempt {
                    job: Job {
                        id: [8; 32],
                        ..job()
                    },
                    ..attempt
                }),
                ..valid
            }),
            Error::Identity,
        ),
    ] {
        let (mut run, terms) = run(&roster, exact);
        let mut transport = Double::new(binding, [reply, Some(answer("next-id"))]);
        assert_eq!(
            run.attempt(&mut transport, terms, 0, false, DEMAND, REQUEST),
            Err(error)
        );
        assert_eq!(
            run.used().0,
            [
                1,
                REQUEST.len() as u128,
                DEMAND.response_bytes.into(),
                7,
                7,
                11
            ]
        );
        assert_eq!(run.attempts()[0].result, Err(error));
        assert!(run.attempts()[0].request_id.is_none());
        assert_eq!(run.lineage().err(), Some(Error::Lineage));
        transport.assert_calls(1);
        if error == Error::Transport {
            assert_eq!(
                run.attempt(&mut transport, terms, 7, true, DEMAND, REQUEST),
                Ok(RESPONSE)
            );
            assert_eq!(run.attempts()[1].attempt.retry_of, Some(1));
            assert_eq!(run.used().0[0], 2);
            assert_eq!(run.lineage().err(), Some(Error::Lineage));
            transport.assert_calls(2);
        }
    }
    let (mut run, terms) = run(&roster, exact);
    let mut transport = Double::new(binding, [Some(valid), Some(valid)]);
    assert_eq!(
        run.attempt(&mut transport, terms, 0, false, DEMAND, REQUEST),
        Ok(RESPONSE)
    );
    assert_eq!(
        run.attempt(&mut transport, terms, 7, false, DEMAND, REQUEST),
        Err(Error::DuplicateRequestId)
    );
    assert_eq!(run.lineage().err(), Some(Error::Lineage));
    assert_eq!(run.used().0[0], 2);
    transport.assert_calls(2);
}

fn text_and_record_bounds() {
    for limits in [
        Limits::production(),
        Limits {
            text_bytes: 1024,
            ..Limits::production()
        },
    ] {
        let cap = limits.text_bytes as usize;
        let roster = review(&MODELS, 4, limits).unwrap();
        for (text, expected) in [
            (String::new(), Err(Error::EmptyText)),
            ("x".into(), Ok(())),
            ("é".into(), Ok(())),
            ("e\u{301}".into(), Err(Error::TextEncoding)),
            ("x".repeat(cap - 1), Ok(())),
            ("é".repeat(cap / 2), Ok(())),
            ("x".repeat(cap + 1), Err(Error::TextBytes)),
        ] {
            assert_eq!(review(&[&text], 1, limits).map(|_| ()), expected);
            let exact = profile(MODELS[0]);
            let (mut run, terms) = run(&roster, exact);
            let mut transport = Double::new(binding(exact), [Some(answer(&text))]);
            assert_eq!(
                run.attempt(&mut transport, terms, 0, false, DEMAND, REQUEST)
                    .map(|_| ()),
                expected
            );
            if expected.is_ok() {
                assert_eq!(
                    run.lineage().unwrap().inline_origin().unwrap(),
                    model_origin(exact.model_id, &[&text])
                );
            } else {
                assert_eq!(run.lineage().err(), Some(Error::Lineage));
            }
            transport.assert_calls(1);
        }
    }

    for limit in [2, Limits::production().requests] {
        let roster = review(
            &MODELS,
            4,
            Limits {
                requests: limit,
                ..Limits::production()
            },
        )
        .unwrap();
        for count in [limit - 1, limit, limit + 1] {
            let ids: Vec<_> = (0..count).map(|i| format!("id-{i}")).collect();
            let exact = profile(MODELS[0]);
            let (mut run, terms) = run(&roster, exact);
            let mut transport = Double::new(binding(exact), ids.iter().map(|id| Some(answer(id))));
            for i in 0..count as u64 {
                assert_eq!(
                    run.attempt(
                        &mut transport,
                        terms,
                        i * DEMAND.millis,
                        false,
                        DEMAND,
                        REQUEST
                    ),
                    Ok(RESPONSE)
                );
            }
            let receipt = run.lineage().unwrap();
            let claimed = Origin::Model {
                model_id: exact.model_id.into(),
                requests: ids.clone(),
            };
            if count > limit {
                assert_eq!(receipt.inline_origin().err(), Some(Error::RequestRecords));
                assert_eq!(
                    receipt.verify_inline(&fixture_recipe(claimed)),
                    Err(Error::RequestRecords)
                );
            } else {
                assert_eq!(receipt.inline_origin().unwrap(), claimed);
                assert_eq!(receipt.verify_inline(&fixture_recipe(claimed)), Ok(()));
            }
            assert_eq!(receipt.attempts().len(), count as usize);
            transport.assert_calls(count as usize);
        }
    }

    let text_bytes = 1024;
    let limits = Limits {
        text_bytes,
        ..Limits::production()
    };
    let id = "r".repeat(text_bytes as usize);
    let exact = profile(MODELS[0]);
    let candidate = fixture_recipe(model_origin(exact.model_id, &[&id]));
    let bytes = candidate.encode(&limits).unwrap().len() as u128;
    for recipe_bytes in [bytes - 1, bytes, bytes + 1] {
        let roster = review(
            &MODELS,
            4,
            Limits {
                recipe_bytes,
                ..limits
            },
        )
        .unwrap();
        let (mut run, terms) = run(&roster, exact);
        let mut transport = Double::new(binding(exact), [Some(answer(&id))]);
        assert_eq!(
            run.attempt(&mut transport, terms, 0, false, DEMAND, REQUEST),
            Ok(RESPONSE)
        );
        let lineage = run.lineage().unwrap();
        let expected = if recipe_bytes < bytes {
            Err(Error::Recipe)
        } else {
            Ok(())
        };
        assert_eq!(lineage.verify_inline(&candidate), expected);
        let mut indexed = candidate.clone();
        indexed.method = "log/fixture".into();
        indexed.settings = vec![0; 32];
        assert_eq!(lineage.verify_inline(&indexed), Err(Error::Lineage));
        transport.assert_calls(1);
    }
}

fn budgets() {
    const RESOURCES: [Resource; 6] = [
        Resource::Requests,
        Resource::RequestBytes,
        Resource::ResponseBytes,
        Resource::Tokens,
        Resource::Millis,
        Resource::Money,
    ];
    let roster = review(&MODELS, 4, Limits::production()).unwrap();
    let exact = profile(MODELS[0]);
    let binding = binding(exact);
    let valid = answer("budget-id");
    let (mut measured, terms) = run(&roster, exact);
    let mut transport = Double::new(binding, [Some(valid)]);
    assert_eq!(
        measured.attempt(&mut transport, terms, 0, false, DEMAND, REQUEST),
        Ok(RESPONSE)
    );
    let demand = measured.used();
    let origin = measured.lineage().unwrap().inline_origin().unwrap();
    transport.assert_calls(1);

    for (i, resource) in RESOURCES.into_iter().enumerate() {
        for available in [demand.0[i] - 1, demand.0[i], demand.0[i] + 1] {
            for narrow_live in [false, true] {
                let mut cap = SLACK;
                cap.0[i] = available;
                let narrow = approval(binding, cap);
                let (initial, live) = if narrow_live {
                    (terms, narrow)
                } else {
                    (narrow, terms)
                };
                let mut run = open(&roster, binding, initial);
                let mut transport = Double::new(binding, [Some(valid)]);
                let result = run.attempt(&mut transport, live, 0, false, DEMAND, REQUEST);
                if available < demand.0[i] {
                    assert_eq!(result, Err(Error::Budget(resource)));
                    assert_eq!(run.used(), Budget::default());
                    assert!(run.attempts().is_empty());
                    transport.assert_calls(0);
                } else {
                    assert_eq!(result, Ok(RESPONSE));
                    assert_eq!(run.used(), demand);
                    assert_eq!(run.lineage().unwrap().inline_origin().unwrap(), origin);
                    transport.assert_calls(1);
                }
            }
        }
        let mut cap = SLACK;
        cap.0[i] = demand.0[i] * 2;
        let terms = approval(binding, cap);
        let mut run = open(&roster, binding, terms);
        let mut transport = Double::new(binding, [Some(valid), Some(answer("budget-id-2"))]);
        for now in [0, DEMAND.millis] {
            assert_eq!(
                run.attempt(&mut transport, terms, now, false, DEMAND, REQUEST),
                Ok(RESPONSE)
            );
        }
        assert_eq!(
            run.attempt(
                &mut transport,
                terms,
                DEMAND.millis * 2,
                false,
                DEMAND,
                REQUEST
            ),
            Err(Error::Budget(resource))
        );
        assert_eq!(run.used().0[i], demand.0[i] * 2);
        transport.assert_calls(2);
    }

    // Unknown outcomes consume an attempt and leave the full upper charge.
    let mut cap = SLACK;
    cap.0[0] = 2;
    let narrow = approval(binding, cap);
    let mut run = open(&roster, binding, narrow);
    let mut transport = Double::new(binding, [None, None]);
    for (now, retry) in [(0, false), (DEMAND.millis, true)] {
        assert_eq!(
            run.attempt(&mut transport, narrow, now, retry, DEMAND, REQUEST),
            Err(Error::Transport)
        );
    }
    assert_eq!(run.used().0, demand.0.map(|amount| amount * 2));
    assert_eq!(
        run.attempt(
            &mut transport,
            terms,
            DEMAND.millis * 2,
            true,
            DEMAND,
            REQUEST
        ),
        Err(Error::Budget(Resource::Requests))
    );
    transport.assert_calls(2);

    // Known outcomes reconcile unused reservations and retain the debit.
    let upper = Demand {
        money: DEMAND.money * 2,
        ..DEMAND
    };
    cap.0[1..].fill(u128::MAX);
    cap.0[5] = upper.money + DEMAND.money;
    let narrow = approval(binding, cap);
    let mut run = open(&roster, binding, narrow);
    let mut transport = Double::new(binding, [Some(valid), Some(answer("budget-id-2"))]);
    for now in [0, DEMAND.millis] {
        assert_eq!(
            run.attempt(&mut transport, narrow, now, false, upper, REQUEST),
            Ok(RESPONSE)
        );
    }
    assert_eq!(run.used(), Budget(demand.0.map(|amount| amount * 2)));
    transport.assert_calls(2);

    for (reached, resource) in [
        (
            Demand {
                response_bytes: DEMAND.response_bytes + 1,
                ..DEMAND
            },
            Resource::ResponseBytes,
        ),
        (
            Demand {
                input_tokens: DEMAND.input_tokens + 1,
                output_tokens: 0,
                ..DEMAND
            },
            Resource::Tokens,
        ),
        (
            Demand {
                output_tokens: DEMAND.output_tokens + 1,
                ..DEMAND
            },
            Resource::Tokens,
        ),
        (
            Demand {
                millis: DEMAND.millis + 1,
                ..DEMAND
            },
            Resource::Millis,
        ),
        (
            Demand {
                money: DEMAND.money + 1,
                ..DEMAND
            },
            Resource::Money,
        ),
    ] {
        let mut run = open(&roster, binding, terms);
        let mut transport = Double::new(binding, [Some(Answer { reached, ..valid })]);
        assert_eq!(
            run.attempt(&mut transport, terms, 0, false, DEMAND, REQUEST),
            Err(Error::Budget(resource))
        );
        assert_eq!(run.used(), demand);
        assert_eq!(run.attempts()[0].request_id.as_deref(), valid.id);
        assert_eq!(run.lineage().err(), Some(Error::Lineage));
        transport.assert_calls(1);
    }

    for expire_consent in [false, true] {
        let mut short = terms;
        if expire_consent {
            short.consent.as_mut().unwrap().expires_ms = 100;
        } else {
            short.cost.as_mut().unwrap().expires_ms = 100;
        }
        for end in [99, 100, 101] {
            let mut run = open(&roster, binding, short);
            let mut transport = Double::new(binding, [Some(valid)]);
            let expected = if end < 100 {
                Ok(RESPONSE)
            } else {
                Err(Error::Expired)
            };
            assert_eq!(
                run.attempt(
                    &mut transport,
                    terms,
                    end - DEMAND.millis,
                    false,
                    DEMAND,
                    REQUEST
                ),
                expected
            );
            transport.assert_calls(usize::from(expected.is_ok()));
            assert_eq!(
                Run::open(
                    Some(&roster),
                    job(),
                    Program::Model(exact),
                    PAYMENT,
                    short,
                    end
                )
                .err(),
                (end >= 100).then_some(Error::Expired)
            );
        }
    }

    let mut run = open(&roster, binding, terms);
    let mut transport = Double::new(binding, []);
    assert_eq!(
        run.attempt(&mut transport, terms, u64::MAX, false, DEMAND, REQUEST),
        Err(Error::Budget(Resource::Millis))
    );
    transport.assert_calls(0);
    let max = Demand {
        money: u128::MAX,
        ..DEMAND
    };
    let mut transport = Double::new(
        binding,
        [Some(Answer {
            reached: max,
            ..valid
        })],
    );
    assert_eq!(
        run.attempt(&mut transport, terms, 0, false, max, REQUEST),
        Ok(RESPONSE)
    );
    assert_eq!(
        run.attempt(&mut transport, terms, DEMAND.millis, false, DEMAND, REQUEST),
        Err(Error::Budget(Resource::Money))
    );
    assert_eq!(run.used().0[5], u128::MAX);
    transport.assert_calls(1);
}

fn zero_and_one_usage() {
    let roster = review(&MODELS, 4, Limits::production()).unwrap();
    let binding = binding(profile(MODELS[0]));
    for (units, request) in [(0_u64, b"".as_slice()), (1, b"x".as_slice())] {
        let demand = Demand {
            response_bytes: units,
            input_tokens: units,
            output_tokens: 0,
            millis: units,
            money: units.into(),
        };
        let mut cap = Budget([units.into(); 6]);
        cap.0[0] = 1;
        let terms = approval(binding, cap);
        let mut run = open(&roster, binding, terms);
        let reply = Answer {
            reached: demand,
            ..answer("id-zero-or-one")
        };
        let mut transport = Double::new(binding, [Some(reply)]);
        assert_eq!(
            run.attempt(&mut transport, terms, 0, false, demand, request),
            Ok(&RESPONSE[..units as usize])
        );
        assert_eq!(run.used(), cap);
        assert!(run.lineage().is_ok());
        transport.assert_calls(1);
    }
}

#[test]
fn pilot_origin_direct_profile() {
    roster_and_authority();
    lineage_and_privacy();
    failed_responses();
    text_and_record_bounds();
    budgets();
    zero_and_one_usage();
}
