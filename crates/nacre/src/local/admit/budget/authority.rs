use std::sync::atomic::Ordering::Relaxed;

use super::*;
use crate::local::{
    auth::{Client, Peer},
    codec::ControlCodec,
    manifest::entries::CONTROLS,
    units::BudgetExpiry,
};

const INVOKER: Invoker<'static> = Invoker {
    principal: "operator",
    client: Client::Cli,
};

fn job(id: u8) -> JobBinding {
    JobBinding {
        id: [id; 32],
        net: Net::new(7, 42).unwrap(),
        grant: Some(GRANT),
        hosting: Hosting::Standalone,
    }
}

fn attempt(id: u8, kind: Effect) -> Attempt {
    Attempt::Work {
        id: AttemptId([id; 32]),
        effect: EFFECT,
        kind,
    }
}

struct Inert {
    height: u64,
    clock: Option<u64>,
    domain: At,
    job: JobBinding,
    debit: Debit,
    paid: bool,
    resolved: bool,
    cap_requests: u32,
    started: u32,
    retransmitted: u32,
}

impl Inert {
    fn new() -> Self {
        Self {
            height: 10,
            clock: Some(10_000),
            domain: source(),
            job: job(1),
            debit: Debit::default(),
            paid: true,
            resolved: false,
            cap_requests: 16,
            started: 0,
            retransmitted: 0,
        }
    }
}

impl Policy for Inert {
    type Intent = Hash;
    type HumanReview = ();

    fn height(&self) -> Result<WorkHeight> {
        Ok(WorkHeight::new(self.height))
    }

    fn read(&self, _: &Check<'_, (), Hash>) -> Result<Hash> {
        Ok([1; 32])
    }

    fn read_live(&self, _: &Check<'_, (), Hash>, _: &Hash) -> Result<()> {
        Ok(())
    }

    fn training(&self, _: &Check<'_, (), Hash>) -> Result<Authorized<Hash, Training>> {
        let authority = if self.paid {
            Training::Session(Session {
                account: ACCOUNT,
                key_id: KEY,
            })
        } else {
            Training::WorkOnly {
                account: ACCOUNT,
                grant: [30; 32],
            }
        };
        Ok(Authorized {
            intent: [7; 32],
            authority,
            debit: self.debit.clone(),
            limits: Limits {
                grant: GRANT,
                caps: Budget {
                    requests: self.cap_requests,
                    amounts: debit(500_000, 12, 19, 23),
                },
                expiry: Some(BudgetExpiry(WorkHeight::new(25))),
            },
        })
    }

    fn metered(
        &self,
        check: &Check<'_, (), Hash>,
        intent: &Hash,
        _: Hosting,
    ) -> Result<Option<MeteredEffect>> {
        let Attempt::Work { kind, .. } = check.attempt else {
            return Err(Code::PermissionDenied);
        };
        let opening = match check.operation {
            "work/commit" => Opening::Protect {
                id: COMMITMENT.0,
                through: 18,
                cost: cost(&[(Resource::Requests, 2), (Resource::DeviceMillis, 100)]),
            },
            "work/reveal" => Opening::Use { id: COMMITMENT.0 },
            _ => Opening::None,
        };
        let mut upper = Cost::default();
        if kind == Effect::ExternalRequest {
            upper.set(Resource::ProviderRequests, 1);
            upper.set_provider_tokens(21, 14)?;
            upper.set(Resource::ExternalCost(CURRENCY_A), 16);
        }
        upper.set(Resource::DeviceMillis, 50);
        Ok(Some(MeteredEffect {
            job: self.job,
            domain: self.domain,
            intent: *intent,
            live: Ceiling {
                expiry: 23,
                cost: envelope(500_000).cost,
            },
            upper,
            opening,
        }))
    }

    fn meter_clock(&self) -> Result<u64> {
        self.clock.ok_or(Code::Unavailable)
    }

    fn opening_resolved(&self, job: JobBinding, effect: EffectId) -> Result<()> {
        if self.resolved && job == self.job && effect == COMMITMENT {
            Ok(())
        } else {
            Err(Code::PermissionDenied)
        }
    }
}

fn hex(hash: Hash) -> String {
    blake3::Hash::from_bytes(hash).to_hex().to_string()
}

fn control(admission: &Admission<Inert>, fixture: &Fixture, index: usize, body: &str) -> Value {
    let entry = &CONTROLS[index];
    let bootstrap = Auth::read_bootstrap(&fixture.data).unwrap();
    admission
        .update(|auth, _| {
            let raw = auth
                .dispatch(
                    entry.path,
                    body.as_bytes(),
                    Peer::test_launcher(INVOKER),
                    Some(&bootstrap),
                )
                .unwrap();
            let value = ControlCodec(entry).decode_response(&raw).unwrap();
            assert_eq!(
                value.get("ok").and_then(Value::as_bool),
                Some(true),
                "{value:?}"
            );
            value
        })
        .unwrap()
}

fn attach(admission: &Admission<Inert>, fixture: &Fixture) -> (HandleId, String) {
    let value = control(
        admission,
        fixture,
        0,
        r#"{"principal":"operator","client":"cli","network":7,"fork":42,"operations":["jobs/page","node/status","work/build","work/commit","work/reveal"],"seconds":1}"#,
    );
    let data = value.get("data").unwrap();
    (
        HandleId::from_wire(data.get("id").unwrap().as_str().unwrap()),
        data.get("handle").unwrap().as_str().unwrap().into(),
    )
}

fn body(operation: &str, key_id: u32, requests: u32, expiry: u64) -> String {
    let budget = format!(
        r#"{{"account":"{}","key_id":{key_id},"requests":{requests},"expiry":"{expiry}","fee_cap":"500000","spend_cap":"12"}}"#,
        hex(ACCOUNT)
    );
    let reference = |name| {
        format!(
            r#"{{"id":"{}","bytes":"1","type":"{name}"}}"#,
            hex([31; 32])
        )
    };
    match operation {
        "work/build" => format!(
            r#"{{"agent":{{"source":{{"head":true}},"profile":"inert","budget":{budget},"signals":0}}}}"#
        ),
        "work/commit" => format!(
            r#"{{"commit":{},"budget":{budget}}}"#,
            reference("Commitment")
        ),
        "work/reveal" => format!(
            r#"{{"opening":{},"payload":{},"budget":{budget}}}"#,
            reference("Reveal"),
            reference("EditPayload")
        ),
        _ => unreachable!(),
    }
}

fn authorize<'a>(
    admission: &'a Admission<Inert>,
    caller: Caller<'a, '_, ()>,
    operation: &str,
    attempt: Attempt,
    requests: u32,
    expiry: u64,
) -> Result<EffectPermit<'a, Inert>> {
    admission.admit(
        caller,
        operation,
        body(operation, KEY, requests, expiry).as_bytes(),
        attempt,
    )
}

fn start(permit: EffectPermit<'_, Inert>) -> Result<Receipt> {
    permit.execute_metered(|policy, _, _, receipt| {
        policy.started += 1;
        Ok(receipt)
    })
}

fn bearer(secret: &str) -> Caller<'static, '_, ()> {
    Caller::Bearer {
        invoking: INVOKER,
        secret,
    }
}

fn attached(handle: &HandleId, id: u8) -> Caller<'static, '_, ()> {
    Caller::Job {
        invoking: INVOKER,
        handle,
        binding: job(id),
    }
}

fn used(admission: &Admission<Inert>) -> Cost {
    totals(&admission.lock().unwrap().journal)
}

pub(super) fn authority_and_effects() {
    let fixture = Fixture::new();
    let mut original = envelope(500_000);
    original.cost.set(Resource::Requests, 2);
    let admission = fixture.start(Inert::new(), Hosting::Standalone);
    admission
        .register_metered_grant(GRANT, owner(KEY), original.clone())
        .unwrap();
    let (_, secret) = attach(&admission, &fixture);
    let run = |id, requests| {
        authorize(
            &admission,
            bearer(&secret),
            "work/build",
            attempt(id, Effect::ExternalRequest),
            requests,
            24,
        )
    };
    let permit = run(1, 2).unwrap();
    assert_eq!(used(&admission).get(Resource::Requests), 1);
    let (permit, ()) = permit.prepare(|_| Ok(())).unwrap();
    let timeout = permit.execute_metered(|policy, _, _, _| {
        policy.started += 1;
        policy.retransmitted += 1;
        Err::<(), _>(Code::Unavailable)
    });
    assert_eq!(timeout, Err(Code::Unavailable));
    assert_eq!(run(1, 2).err(), Some(Code::PermissionDenied));
    assert_eq!(
        admission
            .update(|_, policy| (policy.started, policy.retransmitted))
            .unwrap(),
        (1, 1)
    );
    assert_eq!(used(&admission).get(Resource::ProviderRequests), 1);
    let before = used(&admission);
    for (operation, raw) in [
        ("node/status", "{}"),
        (
            "jobs/page",
            &format!(r#"{{"job_id":"{}"}}"#, hex(job(1).id)),
        ),
    ] {
        admission
            .admit(bearer(&secret), operation, raw.as_bytes(), Attempt::Read)
            .unwrap()
            .execute(|_, _, _| Ok(()))
            .unwrap();
    }
    OperationCodec::new("work/build")
        .unwrap()
        .decode_request(body("work/build", KEY, 2, 24).as_bytes())
        .unwrap();
    assert_eq!(used(&admission), before);
    drop(admission);

    let admission = fixture.start(Inert::new(), Hosting::Standalone);
    admission
        .register_metered_grant(GRANT, owner(KEY), original)
        .unwrap();
    assert_eq!(
        authorize(
            &admission,
            bearer(&secret),
            "work/build",
            attempt(2, Effect::ExternalRequest),
            16,
            24
        )
        .err(),
        Some(Code::Unauthenticated)
    );
    let (handle, _) = attach(&admission, &fixture);
    let run = |id, requests| {
        authorize(
            &admission,
            attached(&handle, 1),
            "work/build",
            attempt(id, Effect::ExternalRequest),
            requests,
            24,
        )
    };
    let mut changed_domain = source();
    changed_domain.block_id = [99; 32];
    admission
        .update(|_, policy| policy.domain = changed_domain)
        .unwrap();
    assert_eq!(run(2, 16).err(), Some(Code::PermissionDenied));
    admission
        .update(|_, policy| {
            policy.domain = source();
            policy.clock = None;
        })
        .unwrap();
    assert_eq!(run(2, 16).err(), Some(Code::Unavailable));
    admission
        .update(|_, policy| policy.clock = Some(9_999))
        .unwrap();
    assert_eq!(run(2, 16).err(), Some(Code::Unavailable));
    admission
        .update(|_, policy| policy.clock = Some(10_001))
        .unwrap();
    assert_eq!(run(2, 1).err(), Some(Code::LimitExceeded));
    assert_eq!(
        authorize(
            &admission,
            attached(&handle, 2),
            "work/build",
            attempt(2, Effect::ExternalRequest),
            16,
            24
        )
        .err(),
        Some(Code::PermissionDenied)
    );
    let receipt = start(run(2, 16).unwrap()).unwrap();
    // A definitively failed retry still consumes both request counters.
    admission.settle_usage(receipt, Cost::default()).unwrap();
    assert_eq!(run(3, 16).err(), Some(Code::LimitExceeded));
    assert_eq!(used(&admission).get(Resource::Requests), 2);
    assert_eq!(used(&admission).get(Resource::ProviderRequests), 2);
    assert_eq!(used(&admission).get(Resource::ProviderTokens), 35);
}

pub(super) fn opening_authority() {
    let fixture = Fixture::new();
    let admission = fixture.start(Inert::new(), Hosting::Standalone);
    admission
        .register_metered_grant(GRANT, owner(KEY), envelope(500_000))
        .unwrap();
    let (handle, secret) = attach(&admission, &fixture);
    let commit = |id, expiry| {
        authorize(
            &admission,
            bearer(&secret),
            "work/commit",
            attempt(id, Effect::Filing),
            16,
            expiry,
        )
    };
    let reveal = |handle, id, kind| {
        authorize(
            &admission,
            attached(handle, 1),
            "work/reveal",
            attempt(id, kind),
            16,
            24,
        )
    };
    admission
        .update(|_, policy| {
            policy.debit = debit(500_000, 0, 0, 0);
            policy.paid = false;
        })
        .unwrap();
    assert_eq!(commit(1, 24).err(), Some(Code::PermissionDenied));
    assert_eq!(used(&admission), Cost::default());
    admission.update(|_, policy| policy.paid = true).unwrap();
    for expiry in [17, 18] {
        assert_eq!(commit(1, expiry).err(), Some(Code::LimitExceeded));
    }
    let (permit, ()) = commit(1, 19).unwrap().prepare(|_| Ok(())).unwrap();
    let paid = cost(&[(Resource::Fees, 500_000)]);
    admission
        .settle_usage(start(permit).unwrap(), paid)
        .unwrap();
    admission
        .update(|_, policy| {
            policy.debit = Debit::default();
            policy.height = 18;
        })
        .unwrap();
    assert_eq!(
        admission.resolve_opening(job(1), COMMITMENT),
        Err(Code::PermissionDenied)
    );

    let permit = reveal(&handle, 2, Effect::Signature).unwrap();
    let raw = format!(r#"{{"id":"{}"}}"#, handle.as_str());
    control(&admission, &fixture, 1, &raw);
    assert_eq!(start(permit).err(), Some(Code::Unauthenticated));
    let (replacement, _) = attach(&admission, &fixture);
    let permit = reveal(&replacement, 3, Effect::Filing).unwrap();
    fixture.time.store(2_000, Relaxed);
    assert_eq!(start(permit).err(), Some(Code::Unauthenticated));
    assert!(
        admission
            .protected_opening(job(1), COMMITMENT)
            .unwrap()
            .is_some()
    );
    let (latest, _) = attach(&admission, &fixture);
    for height in [19, 20] {
        admission
            .update(|_, policy| policy.height = height)
            .unwrap();
        assert_eq!(
            reveal(&latest, 4, Effect::Filing).err(),
            Some(Code::Expired)
        );
    }
    admission.update(|_, policy| policy.height = 18).unwrap();
    // The two failed-to-start attempts remain consumed. A later checked
    // retry uses the free part of the grant beyond the consumed hold.
    start(reveal(&latest, 4, Effect::Filing).unwrap()).unwrap();
    admission
        .update(|_, policy| policy.resolved = true)
        .unwrap();
    admission.resolve_opening(job(1), COMMITMENT).unwrap();
    assert_eq!(
        admission.protected_opening(job(1), COMMITMENT).unwrap(),
        None
    );
    assert_eq!(used(&admission).get(Resource::Requests), 4);
    assert_eq!(used(&admission).get(Resource::Fees), 500_000);
    admission
        .update(|_, policy| policy.debit = debit(0, 3, 0, 0))
        .unwrap();
    let payment = authorize(
        &admission,
        attached(&latest, 1),
        "work/build",
        attempt(5, Effect::Payment),
        16,
        24,
    )
    .unwrap();
    admission
        .settle_usage(start(payment).unwrap(), cost(&[(Resource::Spend, 3)]))
        .unwrap();
    assert_eq!(used(&admission).get(Resource::Requests), 5);
    assert_eq!(used(&admission).get(Resource::Spend), 3);
}

pub(super) fn competing_job_authority() {
    let fixture = Fixture::new();
    let mut policy = Inert::new();
    policy.cap_requests = 4;
    let admission = fixture.start(policy, Hosting::Standalone);
    let mut grant = envelope(500_000);
    grant.cost.set(Resource::Requests, 4);
    admission
        .register_metered_grant(GRANT, owner(KEY), grant)
        .unwrap();
    let (handle, secret) = attach(&admission, &fixture);
    let commit = authorize(
        &admission,
        bearer(&secret),
        "work/commit",
        attempt(1, Effect::Filing),
        3,
        19,
    )
    .unwrap();
    admission
        .settle_usage(start(commit).unwrap(), Cost::default())
        .unwrap();

    admission.update(|_, policy| policy.job = job(2)).unwrap();
    let competing = authorize(
        &admission,
        attached(&handle, 2),
        "work/build",
        attempt(2, Effect::Work),
        4,
        19,
    )
    .unwrap();
    admission
        .settle_usage(start(competing).unwrap(), Cost::default())
        .unwrap();
    assert_eq!(used(&admission).get(Resource::Requests), 2);

    admission
        .update(|_, policy| {
            policy.job = job(1);
            policy.height = 18;
            policy.cap_requests = 3;
        })
        .unwrap();
    let reveal = || {
        authorize(
            &admission,
            attached(&handle, 1),
            "work/reveal",
            attempt(3, Effect::Filing),
            3,
            19,
        )
    };
    assert_eq!(reveal().err(), Some(Code::LimitExceeded));
    assert_eq!(used(&admission).get(Resource::Requests), 2);
    admission
        .update(|_, policy| policy.cap_requests = 4)
        .unwrap();
    let reveal = reveal().unwrap();
    admission
        .settle_usage(start(reveal).unwrap(), Cost::default())
        .unwrap();
    assert_eq!(used(&admission).get(Resource::Requests), 3);
}
