use std::cell::RefCell;

use nacre_codec::Hash;
use nacre_order::node::{At, Failure};

use super::Code;

const OPERATION: &str = "work/commit";
use crate::{
    local::{
        admit::{
            Attempt, Authorized, Check, Effect, Hosting, JobBinding, Policy,
            budget::{Ceiling, Cost, MeteredEffect, Opening},
        },
        codec::Value,
        journal::{EffectId, GrantId},
        objects::Reference,
        spend::Training,
        units::WorkHeight,
    },
    training::enroll::{self, Acknowledgment, Checked, Intent, Journal, Signed},
};

#[derive(Eq, PartialEq)]
pub(in crate::local) struct Plan {
    pub(in crate::local) signed: Signed,
    pub(in crate::local) intent: Intent,
    pub(in crate::local) checked: Checked,
    pub(in crate::local) job: JobBinding,
    pub(in crate::local) domain: At,
    pub(in crate::local) live: Ceiling,
    pub(in crate::local) upper: Cost,
    pub(in crate::local) opening: Cost,
}

/// The checked host resolves the scoped Ref, verifies the full signed
/// record and rechecks branch, consent, live trial and 48 authority. The
/// same call runs again during permit execution. Hosted use stays closed.
trait Host: Send {
    fn authorize(
        &self,
        check: &Check<'_, (), Plan>,
        reference: Reference,
    ) -> Result<Authorized<Plan, Training>, Code>;

    fn height(&self) -> Result<WorkHeight, Code>;

    fn clock(&self) -> Result<u64, Code>;
}

/// Check the prepared opening receipt without opening or reading its payload.
/// Admission separately reserves exactly these reviewed resources.
trait ProtectedJournal: Journal + Send {
    fn check_opening(&self, signed: Hash, through: u64, cost: &Cost) -> Result<(), Code>;
}

/// The only wired sink is inert. Production must supply the protected
/// journal and checked host before it can construct this owner.
type Sink = dyn FnMut(Hash, Hash, &[u8]) -> Result<Acknowledgment, enroll::Error> + Send;

pub(in crate::local) struct Owner {
    host: Box<dyn Host>,
    journal: RefCell<Box<dyn ProtectedJournal>>,
    sink: Box<Sink>,
}

impl Owner {
    pub(in crate::local) fn send(&mut self, plan: &Plan) -> Result<Value, Code> {
        send(plan, self.journal.get_mut().as_mut(), &mut self.sink)
    }
}

pub(in crate::local) fn send(
    plan: &Plan,
    journal: &mut dyn Journal,
    sink: impl FnOnce(Hash, Hash, &[u8]) -> Result<Acknowledgment, enroll::Error>,
) -> Result<Value, Code> {
    enroll::send(journal, &plan.signed, plan.intent, sink).map_err(code)?;
    let review = plan.signed.burn_review();
    let amount = |value: u128| Value::String(value.to_string());
    Ok(Value::Object(
        [
            (
                "id".into(),
                Value::String(blake3::Hash::from(plan.signed.id()).to_hex().to_string()),
            ),
            ("burn_if_registered".into(), amount(review.if_registered)),
            ("burn_if_skipped".into(), amount(review.if_skipped)),
            (
                "refund_on_omission".into(),
                amount(review.refund_on_omission),
            ),
            (
                "burn_at_parent".into(),
                plan.checked
                    .inclusion
                    .burn(review)
                    .map_or(Value::Null, amount),
            ),
            // The last height that can register it (spec 13 §2).
            (
                "register_by".into(),
                Value::String(plan.signed.terms().closes().to_string()),
            ),
        ]
        .into(),
    ))
}

impl Policy for Owner {
    type Intent = Plan;
    type HumanReview = ();

    fn height(&self) -> Result<WorkHeight, Code> {
        self.host.height()
    }

    fn training(&self, check: &Check<'_, (), Plan>) -> Result<Authorized<Plan, Training>, Code> {
        authorize_with(check, |check, reference| {
            self.host.authorize(check, reference)
        })
    }

    fn metered(
        &self,
        check: &Check<'_, (), Plan>,
        plan: &Plan,
        hosting: Hosting,
    ) -> Result<Option<MeteredEffect>, Code> {
        if hosting != Hosting::Standalone {
            return Err(Code::PermissionDenied);
        }
        let mut journal = self.journal.borrow_mut();
        if plan.signed.needs_opening() {
            journal.check_opening(plan.signed.id(), plan.signed.landing(), &plan.opening)?;
        }
        meter(check, plan, journal.as_mut())
    }

    fn meter_clock(&self) -> Result<u64, Code> {
        self.host.clock()
    }
}

pub(in crate::local) fn authorize_with(
    check: &Check<'_, (), Plan>,
    authorize: impl FnOnce(&Check<'_, (), Plan>, Reference) -> Result<Authorized<Plan, Training>, Code>,
) -> Result<Authorized<Plan, Training>, Code> {
    if check.operation != OPERATION || check.training_tag != Some(48) {
        return Err(Code::PermissionDenied);
    }
    let Attempt::Work {
        id,
        effect,
        kind: Effect::Filing,
    } = check.attempt
    else {
        return Err(Code::PermissionDenied);
    };
    let reference = Reference::from_value(
        check.input.get("commit").ok_or(Code::InvalidArgument)?,
        "Commitment",
    )?;
    let allowed = authorize(check, reference)?;
    let plan = &allowed.intent;
    if reference.id() != plan.signed.id()
        || reference.bytes() as u128 != plan.signed.bytes().len() as u128
        || effect != EffectId(plan.signed.id())
        || plan.intent.attempt != id.0
        || allowed.limits.grant != GrantId(plan.intent.grant)
        || plan.job.id != plan.intent.job
        || plan.job.grant != Some(allowed.limits.grant)
        || plan.job.net != check.net
        || plan.domain.block_id != plan.checked.head
        || plan.domain.height.checked_add(1) != Some(plan.checked.next)
        || allowed.debit.fees.get() != plan.signed.fee()
    {
        return Err(Code::PermissionDenied);
    }
    Ok(allowed)
}

pub(in crate::local) fn meter(
    check: &Check<'_, (), Plan>,
    plan: &Plan,
    journal: &mut dyn Journal,
) -> Result<Option<MeteredEffect>, Code> {
    if let Some(pinned) = check.pinned {
        enroll::reconcile(journal, plan.signed.terms(), plan.checked).map_err(code)?;
        if pinned != plan {
            return Err(Code::StaleReference);
        }
        enroll::check_start(journal, plan.signed.terms(), plan.intent, plan.checked)
            .map_err(code)?;
    } else {
        enroll::begin(journal, &plan.signed, plan.intent, plan.checked).map_err(code)?;
    }
    Ok(Some(MeteredEffect {
        job: plan.job,
        domain: plan.domain,
        intent: plan.signed.id(),
        live: plan.live.clone(),
        upper: plan.upper.clone(),
        opening: Opening::Protect {
            id: plan.signed.id(),
            through: plan.signed.landing(),
            cost: plan.opening.clone(),
        },
    }))
}

pub(in crate::local) fn code(error: enroll::Error) -> Code {
    use enroll::Error;
    match error {
        Error::Storage => Code::Unavailable,
        Error::Capacity | Error::History(Failure::RateLimited) => Code::LimitExceeded,
        Error::Mismatch => Code::Unverified,
        Error::Window => Code::Expired,
        Error::History(Failure::WrongBranch) => Code::WrongBranch,
        Error::IncompleteHistory | Error::History(Failure::MissingData) => Code::MissingData,
        Error::History(_) => Code::Unverified,
        Error::Included | Error::Duplicate => Code::PermissionDenied,
        Error::Pending => Code::FilingInProgress,
        Error::Occupied => Code::Busy,
    }
}
#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering::Relaxed},
    };

    use nacre_crypto::Net;
    use nacre_rules::admission::RegistrationParameters;

    use super::*;
    use crate::{
        local::{
            admit::{
                Admission, Caller,
                budget::{Owner as GrantOwner, Resource},
            },
            auth::{Client, Invoker},
            cli::{agent_test_auth, agent_test_handle},
            codec::OperationCodec,
            http::Request,
            journal::{AttemptId, Budget, Debit, Journal as BudgetJournal},
            spend::Limits,
            units::BaseAmount,
        },
        training::enroll::{
            Delivery, Inclusion,
            tests::{Disk, Fixture, NET, Scratch, intent, observation},
        },
    };

    const INVOKER: Invoker<'static> = Invoker {
        principal: "operator",
        client: Client::Cli,
    };
    const HEIGHT: u64 = 10;
    const GRANT: GrantId = GrantId([1; 32]);

    #[derive(Clone, Copy)]
    struct Caps {
        requests: u32,
        fees: u128,
        spend: u128,
        device: u128,
        expiry: u64,
    }

    impl Caps {
        fn cost(self) -> Cost {
            cost(&[
                (Resource::Requests, self.requests.into()),
                (Resource::Fees, self.fees),
                (Resource::Spend, self.spend),
                (Resource::DeviceMillis, self.device),
            ])
        }
    }

    fn cost(entries: &[(Resource, u128)]) -> Cost {
        let mut cost = Cost::default();
        for &(resource, amount) in entries {
            cost.set(resource, amount);
        }
        cost
    }

    fn debit(fees: u128, spend: u128) -> Debit {
        let mut debit = Debit::default();
        debit.fees = BaseAmount::new(fees);
        debit.spend = BaseAmount::new(spend);
        debit
    }

    impl ProtectedJournal for Disk {
        fn check_opening(&self, signed: Hash, through: u64, required: &Cost) -> Result<(), Code> {
            let (landing, requests, millis) =
                self.opening_terms(signed).ok_or(Code::MissingData)?;
            let agreed = cost(&[
                (Resource::Requests, requests.into()),
                (Resource::DeviceMillis, millis.into()),
            ]);
            if (landing, &agreed) != (through, required) {
                return Err(Code::PermissionDenied);
            }
            Ok(())
        }
    }

    struct PolicyFixture {
        signed: Signed,
        author: Hash,
        caps: Caps,
        allowed: Arc<AtomicBool>,
        reviews: Arc<AtomicU32>,
    }

    impl Host for PolicyFixture {
        fn authorize(
            &self,
            check: &Check<'_, (), Plan>,
            reference: Reference,
        ) -> Result<Authorized<Plan, Training>, Code> {
            self.reviews.fetch_add(1, Relaxed);
            if !self.allowed.load(Relaxed) {
                return Err(Code::PermissionDenied);
            }
            if reference.id() != self.signed.id() {
                return Err(Code::StaleReference);
            }
            let Attempt::Work { id, .. } = check.attempt else {
                return Err(Code::PermissionDenied);
            };
            let mut intent = intent(0);
            intent.attempt = id.0;
            Ok(Authorized {
                intent: Plan {
                    signed: self.signed.clone(),
                    intent,
                    checked: observation(&self.signed, HEIGHT, Inclusion::Absent),
                    job: binding(),
                    domain: At {
                        network: NET.0,
                        fork: NET.1,
                        height: HEIGHT - 1,
                        block_id: intent.parent,
                    },
                    live: Ceiling {
                        expiry: self.caps.expiry,
                        cost: self.caps.cost(),
                    },
                    upper: cost(&[(Resource::DeviceMillis, 50)]),
                    opening: cost(&[(Resource::Requests, 2), (Resource::DeviceMillis, 100)]),
                },
                authority: Training::Submission {
                    account: self.author,
                    authority: self.signed.id(),
                },
                limits: Limits {
                    grant: GRANT,
                    caps: Budget {
                        requests: self.caps.requests,
                        amounts: debit(self.caps.fees, self.caps.spend),
                    },
                    expiry: None,
                },
                debit: debit(self.signed.fee(), 12),
            })
        }

        fn height(&self) -> Result<WorkHeight, Code> {
            Ok(WorkHeight::new(HEIGHT - 1))
        }

        fn clock(&self) -> Result<u64, Code> {
            Ok(1_000)
        }
    }

    fn binding() -> JobBinding {
        JobBinding {
            id: intent(0).job,
            net: Net::new(NET.0, NET.1).unwrap(),
            grant: Some(GRANT),
            hosting: Hosting::Standalone,
        }
    }

    fn authorization(secret: &str) -> Caller<'static, '_, ()> {
        Caller::Bearer {
            invoking: INVOKER,
            secret,
        }
    }

    struct Case<'a> {
        root: Scratch,
        fixture: &'a Fixture,
        caps: Caps,
        allowed: Arc<AtomicBool>,
        reviews: Arc<AtomicU32>,
        packets: Arc<AtomicU32>,
        repeat: bool,
    }

    impl<'a> Case<'a> {
        fn new(fixture: &'a Fixture, caps: Caps) -> Self {
            let root = Scratch::new();
            for directory in ["data", "config"] {
                crate::training::enroll::tests::private::dir(&root.0.join(directory)).unwrap();
            }
            Self {
                root,
                fixture,
                caps,
                allowed: Arc::new(AtomicBool::new(true)),
                reviews: Arc::default(),
                packets: Arc::default(),
                repeat: false,
            }
        }

        fn reopen(&self) -> (Admission<Owner>, String) {
            let data = self.root.0.join("data");
            let config = self.root.0.join("config");
            let policy = format!(
                r#"{{"version":1,"grants":[{{"principal":"operator","client":"cli","network":{},"fork":{},"operations":["work/commit"]}}]}}"#,
                NET.0, NET.1
            );
            let (root, mut auth) =
                agent_test_auth(&data, &config, binding().net, policy.as_bytes());
            // The handle lives for 60 s. Under the full parallel suite one reopen can
            // outlast that on the real clock, so fix the auth clock like the host clock.
            auth.set_test_clock(|| 1_000);
            let secret = agent_test_handle(&root, &mut auth, INVOKER, r#"["work/commit"]"#);
            let journal = BudgetJournal::open(&root).unwrap();
            let packets = Arc::clone(&self.packets);
            let repeat = self.repeat;
            let expected = self.fixture.prepared.clone();
            let store = self.fixture.store.0.clone();
            let admission = Admission::new(
                auth,
                journal,
                Owner {
                    host: Box::new(PolicyFixture {
                        signed: expected.clone(),
                        author: self.fixture.author,
                        caps: self.caps,
                        allowed: Arc::clone(&self.allowed),
                        reviews: Arc::clone(&self.reviews),
                    }),
                    journal: RefCell::new(Box::new(self.disk())),
                    sink: Box::new(move |id, _, bytes| {
                        assert_eq!((id, bytes), (expected.id(), expected.bytes()));
                        let disk = Disk::open(&store);
                        assert_eq!(disk.persisted_bytes(id).unwrap(), bytes);
                        let progress = disk.progress(id).unwrap().unwrap();
                        assert_eq!(progress.delivery, Delivery::Uncertain);
                        assert!(progress.exposed);
                        if expected.needs_opening() {
                            assert!(disk.opening_terms(id).is_some());
                        }
                        packets.fetch_add(1 + u32::from(repeat), Relaxed);
                        Ok(Acknowledgment::Unobserved)
                    }),
                },
                Hosting::Standalone,
            );
            admission
                .register_metered_grant(
                    GRANT,
                    GrantOwner {
                        principal: INVOKER.principal.into(),
                        account: self.fixture.author,
                        key_id: 0,
                        network: NET.0,
                        fork: NET.1,
                    },
                    Ceiling {
                        expiry: self.caps.expiry,
                        cost: self.caps.cost(),
                    },
                )
                .unwrap();
            (admission, secret)
        }

        fn disk(&self) -> Disk {
            Disk::open(&self.fixture.store.0)
        }

        fn request(&self) -> Vec<u8> {
            let signed = &self.fixture.prepared;
            let caps = self.caps;
            format!(r#"{{"commit":{{"id":"{}","bytes":"{}","type":"Commitment"}},"budget":{{"account":"{}","key_id":0,"requests":{},"expiry":"{}","fee_cap":"{}","spend_cap":"{}"}}}}"#,
                blake3::Hash::from(signed.id()), signed.bytes().len(), blake3::Hash::from(self.fixture.author), caps.requests, caps.expiry, caps.fees, caps.spend).into_bytes()
        }

        fn attempt(&self, id: u8) -> Attempt {
            Attempt::Work {
                id: AttemptId(intent(id).attempt),
                effect: EffectId(self.fixture.prepared.id()),
                kind: Effect::Filing,
            }
        }
    }

    #[test]
    fn commit_burn() {
        const BALANCE: u128 = 2_000;
        for (maturity, fee) in [(0, 1_100), (HEIGHT, 0)] {
            let params = RegistrationParameters {
                maturity,
                stamp_bits: 0,
                free_bits: 0,
                ..RegistrationParameters::default()
            };
            let fixture = Fixture::with_parameters(params, BALANCE);
            let case = Case::new(
                &fixture,
                Caps {
                    requests: 3,
                    fees: fee,
                    spend: 12,
                    device: 150,
                    expiry: fixture.prepared.landing() + 1,
                },
            );
            let (admission, secret) = case.reopen();
            let body = case.request();
            let headers = hyper::HeaderMap::try_from(&std::collections::HashMap::from([
                ("host".to_owned(), "localhost".to_owned()),
                ("accept".into(), "application/json".into()),
                ("content-type".into(), "application/json".into()),
                ("content-length".into(), body.len().to_string()),
                ("authorization".into(), format!("Bearer {secret}")),
            ]))
            .unwrap();
            #[cfg(unix)]
            let request = Request::validate(
                &hyper::Method::POST,
                "HTTP/1.1",
                "/v1/work/commit",
                &headers,
                "localhost",
            )
            .unwrap();
            // A Windows request without a browser origin.
            #[cfg(windows)]
            let request = Request::validate_with_origin(
                &hyper::Method::POST,
                "HTTP/1.1",
                "/v1/work/commit",
                &headers,
                "localhost",
                None,
            )
            .unwrap();
            let response = request.dispatch(&admission, None, &body);
            assert_eq!(response.status, hyper::StatusCode::OK);
            let codec = OperationCodec::new(OPERATION).unwrap();
            let envelope = codec.decode_response(&response.body).unwrap();
            let value = envelope.get("data").unwrap();
            let amount = |value: u128| Value::String(value.to_string());
            assert_eq!(value.get("burn_if_registered"), Some(&amount(fee)));
            assert_eq!(value.get("burn_if_skipped"), Some(&amount(0)));
            assert_eq!(value.get("refund_on_omission"), Some(&amount(0)));
            assert_eq!(value.get("burn_at_parent"), Some(&amount(0)));
            let displayed = crate::local::client::human_result(value).unwrap();
            assert!(displayed.contains(&format!("burn_if_registered: \"{fee}\"")));
            let result = crate::local::mcp::tool_result(&response.body).unwrap();
            assert_eq!(
                result.structured_content.unwrap()["data"]["burn_if_registered"],
                fee.to_string()
            );
            assert!(
                result.content[0]
                    .as_text()
                    .unwrap()
                    .text
                    .contains(&format!("Registration burns {fee} base units if included."))
            );
            assert_eq!(case.packets.load(Relaxed), 1);
            drop(admission);

            let alternate = fixture.relay_prepared_core();
            assert_ne!(alternate.id(), fixture.prepared.id());
            let mut disk = case.disk();
            assert!(matches!(
                enroll::begin(
                    &mut disk,
                    &alternate,
                    intent(2),
                    observation(&alternate, HEIGHT, Inclusion::Absent),
                ),
                Err(enroll::Error::Occupied)
            ));
            assert!(disk.persisted_bytes(alternate.id()).is_none());
            fixture.check_burn_outcomes(params, BALANCE);

            let fresh = Scratch::new();
            let mut disk = Disk::open(&fresh.0);
            let attempt = intent(3);
            enroll::begin(
                &mut disk,
                &alternate,
                attempt,
                observation(&alternate, HEIGHT, Inclusion::Absent),
            )
            .unwrap();
            disk.fail_send = true;
            assert!(matches!(
                enroll::send(&mut disk, &alternate, attempt, |_, _, _| {
                    panic!("send before durable exposure")
                }),
                Err(enroll::Error::Storage)
            ));
            assert_eq!(
                Disk::open(&fresh.0)
                    .progress(alternate.id())
                    .unwrap()
                    .unwrap()
                    .delivery,
                Delivery::Intent
            );
        }
    }

    #[test]
    fn work_commit_rechecks_and_reopens_reserved_attempts() {
        let fixture = Fixture::new();
        let caps = Caps {
            requests: 5,
            fees: 30,
            spend: 36,
            device: 250,
            expiry: fixture.prepared.landing() + 1,
        };
        let mut case = Case::new(&fixture, caps);
        case.repeat = true;
        let request = case.request();
        let (admission, secret) = case.reopen();
        let id = fixture.prepared.id();
        let effect = EffectId(id);
        let lower = cost(&[(Resource::Requests, 2), (Resource::DeviceMillis, 99)]);
        assert_eq!(
            case.disk()
                .check_opening(id, fixture.prepared.landing(), &lower),
            Err(Code::PermissionDenied)
        );
        let permit = admission
            .admit(authorization(&secret), OPERATION, &request, case.attempt(1))
            .unwrap();
        assert_eq!(
            case.disk().progress(id).unwrap().unwrap().delivery,
            Delivery::Intent
        );
        assert_eq!(
            admission
                .protected_opening(binding(), effect)
                .unwrap()
                .unwrap()
                .0,
            fixture.prepared.landing()
        );
        // Crash after reserve. No receipt proves a started send, and the
        // durable attempt ledger refuses to issue a fresh permit for it.
        let first = intent(1);
        assert!(
            admission
                .recover_usage_receipt(binding(), AttemptId(first.attempt), effect)
                .is_err()
        );
        drop(permit);
        drop(admission);
        let (admission, secret) = case.reopen();
        assert_eq!(
            admission.dispatch(authorization(&secret), OPERATION, &request, case.attempt(1)),
            Err(Code::PermissionDenied)
        );
        assert_eq!(case.packets.load(Relaxed), 0);
        enroll::timeout(&mut case.disk(), id, first).unwrap();

        let permit = admission
            .admit(authorization(&secret), OPERATION, &request, case.attempt(2))
            .unwrap();
        case.allowed.store(false, Relaxed);
        assert_eq!(
            permit.execute_metered(|_, _, _, _| panic!("started without live authority")),
            Err::<(), _>(Code::PermissionDenied)
        );
        assert_eq!(case.packets.load(Relaxed), 0);
        assert_eq!(
            case.disk().progress(id).unwrap().unwrap().delivery,
            Delivery::Intent
        );
        case.allowed.store(true, Relaxed);
        enroll::timeout(&mut case.disk(), id, intent(2)).unwrap();

        let result = admission
            .dispatch(authorization(&secret), OPERATION, &request, case.attempt(3))
            .unwrap();
        assert_eq!(
            result.get("id").unwrap().as_str(),
            Some(blake3::Hash::from(id).to_hex().as_str())
        );
        assert_eq!(case.packets.load(Relaxed), 2);
        assert_eq!(
            case.disk().progress(id).unwrap().unwrap().delivery,
            Delivery::Uncertain
        );
        assert!(
            admission
                .recover_usage_receipt(binding(), AttemptId(intent(3).attempt), effect)
                .is_ok()
        );
        assert!(case.reviews.load(Relaxed) >= 6);
        drop(admission);

        let (admission, secret) = case.reopen();
        enroll::timeout(&mut case.disk(), id, intent(3)).unwrap();
        // Three consumed attempts and two reserved reveal attempts leave
        // zero free requests, including after the one transport repeat.
        assert_eq!(
            admission.dispatch(authorization(&secret), OPERATION, &request, case.attempt(4)),
            Err(Code::LimitExceeded)
        );
        assert_eq!(case.packets.load(Relaxed), 2);
    }

    #[test]
    fn work_commit_budget_neighbors() {
        for delta in [-1, 0, 1] {
            for limit in 0..5 {
                let mut fixture = Fixture::new();
                if limit == 0 {
                    fixture.prepared = fixture.relay_prepared_core();
                    assert!(!fixture.prepared.needs_opening());
                }
                let landing = fixture.prepared.landing();
                let mut caps = Caps {
                    requests: 3,
                    fees: 10,
                    spend: 12,
                    device: 150,
                    expiry: landing + 1,
                };
                match limit {
                    0 => caps.requests = caps.requests.checked_add_signed(delta).unwrap(),
                    1 => caps.fees = caps.fees.checked_add_signed(delta.into()).unwrap(),
                    2 => caps.spend = caps.spend.checked_add_signed(delta.into()).unwrap(),
                    3 => caps.device = caps.device.checked_add_signed(delta.into()).unwrap(),
                    _ => caps.expiry = caps.expiry.checked_add_signed(delta.into()).unwrap(),
                }
                let case = Case::new(&fixture, caps);
                let (admission, secret) = case.reopen();
                let result = admission.dispatch(
                    authorization(&secret),
                    OPERATION,
                    &case.request(),
                    case.attempt(1),
                );
                if delta < 0 {
                    assert_eq!(result, Err(Code::LimitExceeded), "limit {limit}");
                    assert_eq!(case.packets.load(Relaxed), 0);
                    assert!(
                        admission
                            .protected_opening(binding(), EffectId(fixture.prepared.id()))
                            .unwrap()
                            .is_none()
                    );
                } else {
                    let id = fixture.prepared.id();
                    assert_eq!(
                        result.unwrap().get("id").unwrap().as_str(),
                        Some(blake3::Hash::from(id).to_hex().as_str())
                    );
                    assert_eq!(case.packets.load(Relaxed), 1);
                    let (through, held) = admission
                        .protected_opening(binding(), EffectId(id))
                        .unwrap()
                        .unwrap();
                    assert_eq!(through, landing);
                    assert_eq!(held.get(Resource::Requests), 2);
                    assert_eq!(held.get(Resource::DeviceMillis), 100);
                }
            }
        }
    }
}
