#[cfg(test)]
#[path = "../../mining.rs"]
#[allow(
    dead_code,
    reason = "The registered reveal test consumes the delay queue"
)]
mod mining;

use super::Code;

const OPERATION: &str = "work/reveal";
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
    training::reveal::{self, Approval, Journal, Prepared, Review},
};
use nacre_order::node::{BranchSnapshot, Failure};

#[derive(Eq, PartialEq)]
pub(in crate::local) struct Plan {
    pub(in crate::local) opening: Prepared,
    pub(in crate::local) approval: Approval,
    pub(in crate::local) attempt: reveal::Attempt,
    pub(in crate::local) job: JobBinding,
    pub(in crate::local) upper: Cost,
}

/// Resolve both scoped references to immutable protected bytes, and check
/// the exact draw, live 49 authority and consent under the Admission lock.
/// Admission calls this again when starting the reserved effect. The
/// checked host and protected store have no live constructor on this pin.
trait Host: Send {
    fn authorize(
        &self,
        check: &Check<'_, (), Plan>,
        opening: Reference,
        payload: Reference,
    ) -> Result<Authorized<Plan, Training>, Code>;

    fn branch(&self) -> Result<BranchSnapshot, Code>;

    fn ceiling(&self, job: JobBinding) -> Result<Ceiling, Code>;

    fn clock(&self) -> Result<u64, Code>;
}

/// Durably stages the signed opening before its decision is recorded.
type Sink = dyn FnMut(Review, &[u8], &[u8]) -> Result<(), reveal::Error> + Send;

pub(in crate::local) struct Owner {
    host: Box<dyn Host>,
    journal: Box<dyn Journal + Send>,
    sink: Box<Sink>,
}

impl Owner {
    pub(in crate::local) fn disclose(&mut self, plan: &Plan) -> Result<Value, Code> {
        disclose(plan, self.journal.as_mut(), &mut self.sink)
    }
}

pub(in crate::local) fn disclose(
    plan: &Plan,
    journal: &mut dyn Journal,
    sink: impl FnOnce(Review, &[u8], &[u8]) -> Result<(), reveal::Error>,
) -> Result<Value, Code> {
    let id = plan
        .opening
        .disclose(plan.approval, plan.attempt, journal, sink)
        .map_err(code)?;
    let id = Value::String(blake3::Hash::from(id).to_hex().to_string());
    Ok(Value::Object([("id".into(), id)].into()))
}

impl Policy for Owner {
    type Intent = Plan;
    type HumanReview = ();

    fn height(&self) -> Result<WorkHeight, Code> {
        Ok(WorkHeight::new(self.host.branch()?.head.height))
    }

    fn training(&self, check: &Check<'_, (), Plan>) -> Result<Authorized<Plan, Training>, Code> {
        authorize_with(check, self.host.branch()?, |check, opening, payload| {
            self.host.authorize(check, opening, payload)
        })
    }

    fn metered(
        &self,
        _check: &Check<'_, (), Plan>,
        plan: &Plan,
        hosting: Hosting,
    ) -> Result<Option<MeteredEffect>, Code> {
        meter(
            plan,
            hosting,
            self.host.ceiling(plan.job)?,
            plan.opening.head(),
        )
    }

    fn meter_clock(&self) -> Result<u64, Code> {
        self.host.clock()
    }
}

pub(in crate::local) fn authorize_with(
    check: &Check<'_, (), Plan>,
    branch: BranchSnapshot,
    authorize: impl FnOnce(
        &Check<'_, (), Plan>,
        Reference,
        Reference,
    ) -> Result<Authorized<Plan, Training>, Code>,
) -> Result<Authorized<Plan, Training>, Code> {
    authorize_signed(check, branch, None, authorize)
}

/// As [`authorize_with`]. `signed` is the opening the node built and signed
/// itself for the request's `commit`; its attempt effect names that
/// commitment instead of the opening.
pub(in crate::local) fn authorize_signed(
    check: &Check<'_, (), Plan>,
    branch: BranchSnapshot,
    signed: Option<super::opening::Signed>,
    authorize: impl FnOnce(
        &Check<'_, (), Plan>,
        Reference,
        Reference,
    ) -> Result<Authorized<Plan, Training>, Code>,
) -> Result<Authorized<Plan, Training>, Code> {
    if check.operation != OPERATION || check.training_tag != Some(49) {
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
    let (opening, payload, commit) = match signed {
        Some(signed) => (signed.opening, signed.payload, Some(signed.commit)),
        None => (
            Reference::from_value(
                check.input.get("opening").ok_or(Code::InvalidArgument)?,
                "Reveal",
            )?,
            Reference::from_value(
                check.input.get("payload").ok_or(Code::InvalidArgument)?,
                "EditPayload",
            )?,
            None,
        ),
    };
    let allowed = authorize(check, opening, payload)?;
    let plan = &allowed.intent;
    let review = plan.opening.review();
    let at = plan.opening.head();
    let account = match allowed.authority {
        Training::WorkOnly { account, .. } | Training::Submission { account, .. } => account,
        Training::Session(session) => session.account,
    };
    let expected = match commit {
        Some(commit) if commit == review.commit => super::opening::effect(commit),
        Some(_) => return Err(Code::PermissionDenied),
        None => review.opening,
    };
    if (opening.id(), opening.bytes()) != (review.opening, review.signed_length)
        || (payload.id(), payload.bytes()) != (review.payload, review.length)
        || effect != EffectId(expected)
        || account != review.author
        || plan.attempt.id != id.0
        || allowed.limits.grant != GrantId(plan.attempt.grant)
        || plan.job.id != plan.attempt.job
        || plan.job.grant != Some(allowed.limits.grant)
        || plan.job.net != check.net
        || (at.network, at.fork) != (check.net.network_id(), check.net.fork_id())
        || !allowed.debit.is_zero()
    {
        return Err(Code::PermissionDenied);
    }
    if plan.opening.branch() != branch {
        return Err(Code::StaleReference);
    }
    plan.opening.check_publication_window().map_err(code)?;
    plan.opening.check_approval(plan.approval).map_err(code)?;
    Ok(allowed)
}

pub(in crate::local) fn meter(
    plan: &Plan,
    hosting: Hosting,
    live: Ceiling,
    domain: nacre_order::node::At,
) -> Result<Option<MeteredEffect>, Code> {
    if hosting != Hosting::Standalone || plan.job.hosting != hosting {
        return Err(Code::PermissionDenied);
    }
    let review = plan.opening.review();
    Ok(Some(MeteredEffect {
        job: plan.job,
        domain,
        intent: review.opening,
        live,
        upper: plan.upper.clone(),
        opening: Opening::Use { id: review.commit },
    }))
}

pub(in crate::local) fn code(error: reveal::Error) -> Code {
    use reveal::Error;
    match error {
        Error::Checked(Failure::WrongBranch) => Code::WrongBranch,
        Error::Checked(Failure::Pending | Failure::MissingData)
        | Error::Early
        | Error::DelayPending
        | Error::MissingPayload => Code::MissingData,
        Error::Checked(Failure::RateLimited)
        | Error::Capacity(_)
        | Error::Overflow
        | Error::Wire(nacre_codec::Error::LengthLimit { .. })
        | Error::Edit(nacre_edit::Error::Limit(_)) => Code::LimitExceeded,
        Error::Inactive | Error::Expired => Code::Expired,
        Error::Authority(_) | Error::Approval | Error::Duplicate => Code::PermissionDenied,
        Error::Storage | Error::Delivery => Code::Unavailable,
        Error::Checked(_)
        | Error::Wire(_)
        | Error::Edit(_)
        | Error::Trial(_)
        | Error::Enrollment
        | Error::View
        | Error::Signals => Code::Unverified,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, Ordering::Relaxed},
    };

    use nacre_crypto::Net;

    use super::*;
    use crate::{
        local::{
            admit::{
                Admission, Caller,
                budget::{Owner as GrantOwner, Resource},
            },
            auth::{Client, Invoker},
            cli::{agent_test_auth, agent_test_handle},
            journal::{
                AttemptId, Budget, Debit, Journal as BudgetJournal, Reserve,
                usage::{AdmissionCheck, Intent},
            },
            spend::Limits,
            units::BaseAmount,
        },
        training::{
            enroll::tests::Scratch,
            reveal::tests::{Disk, operation_opening},
        },
    };

    const INVOKER: Invoker<'static> = Invoker {
        principal: "operator",
        client: Client::Cli,
    };
    const GRANT: GrantId = GrantId([20; 32]);
    const JOB: [u8; 32] = [21; 32];

    struct CheckedHost {
        opening: Prepared,
        branch: Arc<Mutex<BranchSnapshot>>,
        live: Arc<Mutex<Ceiling>>,
        allowed: Arc<AtomicBool>,
        checks: Arc<AtomicU32>,
    }

    impl Host for CheckedHost {
        fn authorize(
            &self,
            check: &Check<'_, (), Plan>,
            _opening: Reference,
            _payload: Reference,
        ) -> Result<Authorized<Plan, Training>, Code> {
            self.checks.fetch_add(1, Relaxed);
            if !self.allowed.load(Relaxed) {
                return Err(Code::PermissionDenied);
            }
            let Attempt::Work { id, .. } = check.attempt else {
                return Err(Code::PermissionDenied);
            };
            let review = self.opening.review();
            Ok(Authorized {
                intent: Plan {
                    opening: self.opening.clone(),
                    approval: self.opening.approve(|terms| terms == review).unwrap(),
                    attempt: reveal::Attempt {
                        id: id.0,
                        grant: GRANT.0,
                        job: JOB,
                    },
                    job: binding(&self.opening),
                    upper: cost(&[(Resource::DeviceMillis, 25)]),
                },
                authority: Training::Submission {
                    account: review.author,
                    authority: review.opening,
                },
                limits: Limits {
                    grant: GRANT,
                    caps: Budget {
                        requests: 3,
                        amounts: debit(10),
                    },
                    expiry: None,
                },
                debit: Debit::default(),
            })
        }

        fn branch(&self) -> Result<BranchSnapshot, Code> {
            Ok(*self.branch.lock().unwrap())
        }

        fn ceiling(&self, _: JobBinding) -> Result<Ceiling, Code> {
            Ok(self.live.lock().unwrap().clone())
        }

        fn clock(&self) -> Result<u64, Code> {
            Ok(2_000)
        }
    }

    fn cost(entries: &[(Resource, u128)]) -> Cost {
        let mut cost = Cost::default();
        for &(resource, amount) in entries {
            cost.set(resource, amount);
        }
        cost
    }

    fn debit(fees: u128) -> Debit {
        let mut debit = Debit::default();
        debit.fees = BaseAmount::new(fees);
        debit
    }

    fn binding(opening: &Prepared) -> JobBinding {
        let at = opening.head();
        JobBinding {
            id: JOB,
            net: Net::new(at.network, at.fork).unwrap(),
            grant: Some(GRANT),
            hosting: Hosting::Standalone,
        }
    }

    struct Fixture {
        path: Scratch,
        branch: Arc<Mutex<BranchSnapshot>>,
        live: Arc<Mutex<Ceiling>>,
        allowed: Arc<AtomicBool>,
        checks: Arc<AtomicU32>,
        packets: Arc<AtomicU32>,
    }

    impl Fixture {
        fn new(opening: &Prepared, requests: u32) -> Self {
            let path = Scratch::new();
            for directory in ["data", "config", "protected"] {
                crate::training::enroll::tests::private::dir(&path.0.join(directory)).unwrap();
            }
            Self {
                path,
                branch: Arc::new(Mutex::new(opening.branch())),
                live: Arc::new(Mutex::new(Ceiling {
                    expiry: opening.review().landing + 2,
                    cost: cost(&[
                        (Resource::Requests, requests.into()),
                        (Resource::Fees, 10),
                        (Resource::DeviceMillis, 100),
                    ]),
                })),
                allowed: Arc::new(AtomicBool::new(true)),
                checks: Arc::default(),
                packets: Arc::default(),
            }
        }

        fn setup(&self, opening: &Prepared) -> Result<(Admission<Owner>, String), Code> {
            let at = opening.head();
            let review = opening.review();
            let policy = format!(
                r#"{{"version":1,"grants":[{{"principal":"operator","client":"cli","network":{},"fork":{},"operations":["work/reveal"]}}]}}"#,
                at.network, at.fork
            );
            let (root, mut auth) = agent_test_auth(
                &self.path.0.join("data"),
                &self.path.0.join("config"),
                binding(opening).net,
                policy.as_bytes(),
            );
            // Keep the 60 s handle off the real clock, as in commit_operation.
            auth.set_test_clock(|| 1_000);
            let secret = agent_test_handle(&root, &mut auth, INVOKER, r#"["work/reveal"]"#);
            let mut journal = BudgetJournal::open(&root).unwrap();
            let ceiling = self.live.lock().unwrap().clone();
            journal
                .provision_metered(
                    GRANT,
                    GrantOwner {
                        principal: INVOKER.principal.into(),
                        account: review.author,
                        key_id: 0,
                        network: at.network,
                        fork: at.fork,
                    },
                    ceiling.clone(),
                )
                .unwrap();
            let commitment = journal
                .metered_mut()
                .unwrap()
                .reserve_checked::<crate::local::journal::Error>(
                    GRANT,
                    AttemptId([30; 32]),
                    AdmissionCheck {
                        intent: Intent {
                            job: JOB,
                            domain: at.into(),
                            effect: review.commit,
                            operation: "work/commit".into(),
                            kind: Effect::Filing as u8,
                            checked_intent: review.commit,
                            upper: cost(&[(Resource::Requests, 1), (Resource::Fees, 10)]),
                            opening: Opening::Protect {
                                id: review.commit,
                                through: review.landing,
                                cost: cost(&[
                                    (Resource::Requests, 2),
                                    (Resource::DeviceMillis, 100),
                                ]),
                            },
                        },
                        ceiling,
                        live_grant: None,
                        height: 1,
                        clock: 1_000,
                    },
                    || Ok(()),
                )
                .map_err(crate::local::spend::journal_error)?;
            assert_eq!(commitment, Reserve::Recorded);
            let packets = Arc::clone(&self.packets);
            let protected = self.path.0.join("protected");
            let owner = Owner {
                host: Box::new(CheckedHost {
                    opening: opening.clone(),
                    branch: Arc::clone(&self.branch),
                    live: Arc::clone(&self.live),
                    allowed: Arc::clone(&self.allowed),
                    checks: Arc::clone(&self.checks),
                }),
                journal: Box::new(Disk::new(&protected)),
                sink: Box::new(move |actual, wire, payload| {
                    assert_eq!(actual, review);
                    assert_eq!(
                        nacre_codec::h(nacre_codec::HashContext::Reveal, wire),
                        review.opening
                    );
                    assert_eq!(
                        nacre_codec::h(nacre_codec::HashContext::EditPayload, payload),
                        review.payload
                    );
                    // The opening is staged before its decision.
                    assert_eq!(Disk::new(&protected).decision(actual), None);
                    packets.fetch_add(1, Relaxed);
                    Ok(())
                }),
            };
            Ok((
                Admission::new(auth, journal, owner, Hosting::Standalone),
                secret,
            ))
        }

        fn call(
            &self,
            admission: &Admission<Owner>,
            secret: &str,
            opening: &Prepared,
            id: u8,
            expiry: u64,
        ) -> Result<Value, Code> {
            admission.dispatch(
                caller(secret),
                OPERATION,
                &request(opening.review(), expiry),
                attempt(opening, id),
            )
        }
    }

    fn caller(secret: &str) -> Caller<'static, '_, ()> {
        Caller::Bearer {
            invoking: INVOKER,
            secret,
        }
    }

    fn request(review: Review, expiry: u64) -> Vec<u8> {
        format!(
            r#"{{"opening":{{"id":"{}","bytes":"{}","type":"Reveal"}},"payload":{{"id":"{}","bytes":"{}","type":"EditPayload"}},"budget":{{"account":"{}","key_id":0,"requests":3,"expiry":"{}","fee_cap":"10","spend_cap":"0"}}}}"#,
            blake3::Hash::from(review.opening), review.signed_length,
            blake3::Hash::from(review.payload), review.length,
            blake3::Hash::from(review.author), expiry,
        ).into_bytes()
    }

    fn attempt(opening: &Prepared, id: u8) -> Attempt {
        Attempt::Work {
            id: AttemptId([id; 32]),
            effect: EffectId(opening.review().opening),
            kind: Effect::Filing,
        }
    }

    #[test]
    fn work_reveal_checks_the_reserved_opening_at_execution() {
        let mut queue = super::mining::DelayQueue::default();
        let opening = operation_opening(|node, height| {
            let jobs = queue.refresh(node).unwrap();
            if height == 5 {
                let [job] = jobs.as_slice() else {
                    panic!("expected the first draw job");
                };
                assert_eq!(job.start(), 1);
                queue.complete(node, job, job.generate().unwrap()).unwrap();
            }
            queue.eligible(node, 1).unwrap().cloned()
        });
        let review = opening.review();
        let landing = review.landing;

        for requests in [2, 3, 4] {
            let fixture = Fixture::new(&opening, requests);
            let result = fixture.setup(&opening);
            if requests < 3 {
                assert!(matches!(result, Err(Code::LimitExceeded)));
            } else {
                let (admission, secret) = result.unwrap();
                assert_eq!(
                    admission
                        .protected_opening(binding(&opening), EffectId(review.commit))
                        .unwrap()
                        .unwrap()
                        .0,
                    landing
                );
                for expiry in [landing, landing + 1, landing + 2] {
                    let raw = request(review, expiry);
                    let permit = admission.admit(
                        caller(&secret),
                        OPERATION,
                        &raw,
                        attempt(&opening, expiry as u8),
                    );
                    if expiry == landing {
                        assert!(matches!(permit, Err(Code::LimitExceeded)));
                    } else {
                        permit.unwrap().abandon_metered().unwrap();
                    }
                }
                assert_eq!(fixture.packets.load(Relaxed), 0);
            }
        }

        for change in ["permission", "ceiling", "branch"] {
            let fixture = Fixture::new(&opening, 3);
            let (admission, secret) = fixture.setup(&opening).unwrap();
            let raw = request(review, landing + 1);
            let permit = admission
                .admit(caller(&secret), OPERATION, &raw, attempt(&opening, 1))
                .unwrap();
            match change {
                "permission" => fixture.allowed.store(false, Relaxed),
                "ceiling" => fixture
                    .live
                    .lock()
                    .unwrap()
                    .cost
                    .set(Resource::DeviceMillis, 99),
                "branch" => fixture.branch.lock().unwrap().revision += 1,
                _ => unreachable!(),
            }
            let result =
                permit.execute_metered(|_, _, _, _| panic!("started after live check failed"));
            let error = match change {
                "permission" => Code::PermissionDenied,
                "ceiling" => Code::LimitExceeded,
                "branch" => Code::StaleReference,
                _ => unreachable!(),
            };
            assert_eq!(result, Err::<(), _>(error));
            assert_eq!(fixture.packets.load(Relaxed), 0);
            assert_eq!(
                Disk::new(&fixture.path.0.join("protected")).decision(review),
                None
            );
            if change == "permission" {
                fixture.allowed.store(true, Relaxed);
                assert_eq!(
                    fixture.call(&admission, &secret, &opening, 1, landing + 1),
                    Err(Code::PermissionDenied)
                );
                let value = fixture
                    .call(&admission, &secret, &opening, 2, landing + 1)
                    .unwrap();
                assert_eq!(
                    value.get("id").unwrap().as_str(),
                    Some(blake3::Hash::from(review.opening).to_hex().as_str())
                );
                assert!(fixture.checks.load(Relaxed) >= 5);
                assert_eq!(fixture.packets.load(Relaxed), 1);
                assert_eq!(
                    Disk::new(&fixture.path.0.join("protected"))
                        .decision(review)
                        .map(|decision| decision.review),
                    Some(review)
                );
                assert!(
                    admission
                        .recover_usage_receipt(
                            binding(&opening),
                            AttemptId([2; 32]),
                            EffectId(review.opening)
                        )
                        .is_ok()
                );
                drop(admission);
                let data = fixture.path.0.join("data");
                let root = crate::local::roots::Root::approve_data(data.to_str().unwrap()).unwrap();
                let reopened = BudgetJournal::open(&root).unwrap();
                assert_eq!(
                    reopened.usage(GRANT).unwrap().amounts.fees,
                    BaseAmount::new(10)
                );
                assert_eq!(reopened.usage(GRANT).unwrap().requests, 3);
            }
        }
    }
}
