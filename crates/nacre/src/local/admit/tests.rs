use std::{
    fs::DirBuilder,
    os::unix::fs::DirBuilderExt,
    sync::{
        Arc, Barrier,
        atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
    },
    thread,
};

use super::*;
use crate::local::{
    auth::{Client, Peer},
    codec::ControlCodec,
    grants::POLICY_FILE,
    manifest::entries::CONTROLS,
    private,
    roots::{Root, tests::TestTree},
    units::{AssetId, BaseAmount, BudgetExpiry},
};

const INVOKER: Invoker<'static> = Invoker {
    principal: "operator",
    client: Client::Cli,
};
const DASHBOARD: Invoker<'static> = Invoker {
    principal: "operator",
    client: Client::Dashboard,
};
const GRANT: GrantId = GrantId([1; 32]);
const ACCOUNT: Hash = [2; 32];
const CAPABILITY: Hash = [3; 32];
const OPS: &str = r#"["bounty/tokenize","chain/head","consent/status","jobs/page","jobs/status","node/logs","node/peers","node/status","node/stop","serve/request","serve/start","serve/tab-total","upgrade/reject","wallet/relay-signed","wallet/send","wallet/submit","work/build","work/commit","work/reveal"]"#;

pub(in crate::local) struct Fixture {
    _tree: TestTree,
    pub(in crate::local) data: Root,
    config: Root,
    pub(in crate::local) time: Arc<AtomicU64>,
}

impl Fixture {
    pub(in crate::local) fn new() -> Self {
        Self::with_operations(OPS)
    }

    fn with_operations(operations: &str) -> Self {
        let tree = TestTree::new();
        let data = tree.0.join("data");
        let config = tree.0.join("config");
        for path in [&data, &config] {
            DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        let config = Root::test_approved(&config);
        let operations: serde_json::Value = serde_json::from_str(operations).unwrap();
        let grants = ["cli", "mcp", "dashboard"].map(|client| {
            serde_json::json!({"principal":"operator","client":client,"network":7,"fork":42,
                "operations":operations})
        });
        private::replace(
            &config,
            POLICY_FILE,
            serde_json::json!({"version":1,"grants":grants})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        Self {
            data: Root::approve_data(data.to_str().unwrap()).unwrap(),
            config,
            time: Arc::new(AtomicU64::new(1_000)),
            _tree: tree,
        }
    }

    pub(in crate::local) fn data_path(&self) -> std::path::PathBuf {
        self._tree.0.join("data")
    }

    pub(in crate::local) fn start<P: Policy>(&self, policy: P, hosting: Hosting) -> Admission<P> {
        let auth = Auth::start(&self.data, self.config.clone(), Net::new(7, 42).unwrap())
            .unwrap_or_else(|error| {
                panic!(
                    "authorization open for {}: {error:?}",
                    self.data_path().display()
                )
            });
        self.admission(auth, policy, hosting)
    }

    fn reopen<P: Policy>(&self, policy: P, hosting: Hosting) -> Admission<P> {
        use std::time::{Duration, Instant};

        let deadline = Instant::now() + Duration::from_secs(2);
        // A parallel test can have forked with the old CLOEXEC lock
        // descriptor just before we dropped the first admission.
        let lock = loop {
            match Auth::lock_data(&self.data, &self.config) {
                Err(Code::Busy) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(5));
                }
                result => break result.unwrap(),
            }
        };
        let auth = Auth::start_locked(
            &self.data,
            self.config.clone(),
            Net::new(7, 42).unwrap(),
            lock,
        )
        .unwrap();
        self.admission(auth, policy, hosting)
    }

    fn admission<P: Policy>(&self, mut auth: Auth, policy: P, hosting: Hosting) -> Admission<P> {
        auth.set_test_clock({
            let time = Arc::clone(&self.time);
            move || time.load(Relaxed)
        });
        let journal = Journal::open(&self.data).unwrap_or_else(|error| {
            panic!("journal open for {}: {error:?}", self.data_path().display())
        });
        let admission = Admission::new(auth, journal, policy, hosting);
        admission.register_grant(GRANT).unwrap();
        admission
    }

    fn attach<P: Policy>(&self, admission: &Admission<P>, operations: &str) -> (HandleId, String) {
        self.attach_client(admission, operations, INVOKER)
    }

    fn attach_client<P: Policy>(
        &self,
        admission: &Admission<P>,
        operations: &str,
        invoking: Invoker<'_>,
    ) -> (HandleId, String) {
        let bootstrap = Auth::read_bootstrap(&self.data).unwrap();
        let value = admission.update(|auth, _| {
            control(auth, 0, Peer::test_launcher(invoking), &bootstrap, &format!(
                r#"{{"principal":"operator","client":"{}","network":7,"fork":42,"operations":{operations},"seconds":1}}"#,
                invoking.client.as_str(),
            ))
        }).unwrap();
        assert_eq!(value.get("ok").and_then(Value::as_bool), Some(true));
        let data = value.get("data").unwrap();
        let text = |field| data.get(field).and_then(Value::as_str).unwrap();
        (HandleId::from_wire(text("id")), text("handle").into())
    }

    fn browser<P: Policy>(&self, admission: &Admission<P>) -> Browser {
        let (_, secret) = self.attach_client(admission, OPS, DASHBOARD);
        admission
            .update(|auth, _| {
                let origin = "http://127.0.0.1:1234";
                let ticket = auth.issue_ticket(&secret, origin).unwrap();
                let (session, csrf) = auth.exchange_ticket(&ticket.secret, origin).unwrap();
                Browser {
                    id: session.id,
                    cookie: session.secret,
                    csrf,
                }
            })
            .unwrap()
    }
}

struct Browser {
    id: HandleId,
    cookie: String,
    csrf: String,
}

impl Browser {
    fn caller<H>(&self) -> Caller<'static, '_, H> {
        Caller::Session {
            invoking: DASHBOARD,
            cookie: &self.cookie,
            csrf: &self.csrf,
        }
    }
}

fn control(auth: &mut Auth, index: usize, peer: Peer<'_>, secret: &str, body: &str) -> Value {
    let entry = &CONTROLS[index];
    let response = auth
        .dispatch(entry.path, body.as_bytes(), peer, Some(secret))
        .unwrap();
    ControlCodec(entry).decode_response(&response).unwrap()
}

pub(in crate::local) struct TestPolicy {
    grant: GrantId,
    limits: Budget,
    consent: Option<Budget>,
    hosted_handle: Option<HandleId>,
    debit: Debit,
    height: u64,
    anchor: u64,
    pub(in crate::local) read_available: bool,
    parent: At,
    session: Option<u32>,
    training_session: Option<u32>,
    work_only: bool,
    finalized: WorkHeight,
    pub(in crate::local) local_starts: u32,
    pub(in crate::local) stop_error: Option<Code>,
    transport: TestTransport,
    closed: bool,
    session_checks: AtomicUsize,
    /// Derive local job accounting from the attempt, as daemon job owners do.
    attempt_grant: bool,
}

#[derive(Default)]
struct TestTransport {
    packets: Vec<u64>,
    pending: Option<u64>,
}

impl TestTransport {
    fn start(&mut self, plan: u64) {
        self.pending = Some(plan);
        self.packets.push(plan);
    }

    fn retransmit(&mut self) {
        self.packets
            .push(self.pending.expect("an attempt has started"));
    }
}

impl TestPolicy {
    pub(in crate::local) fn new(requests: u32) -> Self {
        let limits = caps(requests, 100, 100, 100, 100);
        Self {
            grant: GRANT,
            limits: limits.clone(),
            consent: Some(limits),
            hosted_handle: None,
            debit: Debit::default(),
            height: 10,
            anchor: 1,
            read_available: true,
            parent: At {
                network: 7,
                fork: 42,
                height: 10,
                block_id: [5; 32],
            },
            session: Some(0),
            training_session: None,
            work_only: true,
            finalized: WorkHeight::new(0),
            local_starts: 0,
            stop_error: None,
            transport: TestTransport::default(),
            closed: false,
            session_checks: AtomicUsize::new(0),
            attempt_grant: false,
        }
    }

    fn allowed<A>(&self, authority: A) -> Authorized<u64, A> {
        Authorized {
            authority,
            intent: self.anchor,
            limits: Limits {
                grant: self.grant,
                caps: self.limits.clone(),
                expiry: Some(BudgetExpiry(WorkHeight::new(20))),
            },
            debit: self.debit.clone(),
        }
    }
}

pub(in crate::local) struct Review {
    operation: &'static str,
    anchor: u64,
}

impl Policy for TestPolicy {
    type Intent = u64;
    type HumanReview = Review;

    fn approval_point(&self) -> Result<At> {
        Ok(self.parent)
    }

    fn height(&self) -> Result<WorkHeight> {
        Ok(WorkHeight::new(self.height))
    }

    // The metering cases use serve/start and serve/request as if the 09 §5
    // profile were enabled, so closed profiles stay off unless a case turns
    // them on.
    fn closed_profiles(&self) -> bool {
        self.closed
    }

    fn grant_ended(&self, grant: GrantId, _used: &Budget) -> bool {
        grant == self.grant && self.finalized >= WorkHeight::new(20)
    }

    fn hosting(&self, identity: &Identity<'_, Review>) -> Result<Hosting> {
        match identity {
            Identity::Scoped { handle, .. } | Identity::Job { handle, .. }
                if self.hosted_handle.as_ref() == Some(handle) =>
            {
                Ok(Hosting::Hosted)
            }
            _ => Ok(Hosting::Standalone),
        }
    }

    fn read(&self, check: &Check<'_, Review, u64>) -> Result<u64> {
        self.read_live(check, &self.anchor)?;
        Ok(self.anchor)
    }

    fn read_live(&self, check: &Check<'_, Review, u64>, intent: &u64) -> Result<()> {
        if let Some(pinned) = check.pinned {
            assert_eq!(pinned, intent);
        }
        if !self.read_available {
            return Err(Code::MissingData);
        }
        if let Some(job) = check.input.get("job_id")
            && job.as_str() != Some(&hex([4; 32]))
        {
            return Err(Code::PermissionDenied);
        }
        Ok(())
    }

    fn anchor(&self, check: &Check<'_, Review, u64>, _: &u64) -> Result<Option<At>> {
        Ok(matches!(
            check.operation,
            "wallet/send" | "wallet/relay-signed" | "upgrade/reject"
        )
        .then_some(self.parent))
    }

    fn provisions_local_grant(&self, _operation: &str) -> bool {
        self.attempt_grant
    }

    fn local(&self, check: &Check<'_, Review, u64>) -> Result<Authorized<u64, ()>> {
        if self.attempt_grant && check.operation == "jobs/cancel" {
            return Ok(Authorized {
                intent: self.anchor,
                authority: (),
                limits: crate::local::jobs::operations::local_limits(check)?,
                debit: Debit::default(),
            });
        }
        if check.operation != "node/stop" {
            return Err(Code::PermissionDenied);
        }
        Ok(self.allowed(()))
    }

    fn session(
        &self,
        check: &Check<'_, Review, u64>,
        _mode: SessionMode,
    ) -> Result<Authorized<u64, Session>> {
        self.session_checks.fetch_add(1, Relaxed);
        let key_id = self.session.ok_or(Code::HumanActionRequired)?;
        if !matches!(
            (check.operation, check.action_tag),
            ("wallet/relay-signed", None) | ("wallet/send", Some(0))
        ) || check.budget.is_none()
        {
            return Err(Code::PermissionDenied);
        }
        if check.operation == "wallet/relay-signed"
            && !matches!(
                check.attempt,
                Attempt::Work {
                    kind: Effect::Filing,
                    ..
                }
            )
        {
            return Err(Code::PermissionDenied);
        }
        Ok(self.allowed(Session {
            account: ACCOUNT,
            key_id,
        }))
    }

    fn training(&self, check: &Check<'_, Review, u64>) -> Result<Authorized<u64, Training>> {
        match (check.operation, check.training_tag) {
            ("work/build", None) | ("work/commit", Some(48)) | ("work/reveal", Some(49)) => (),
            _ => return Err(Code::PermissionDenied),
        }
        Ok(self.allowed(if let Some(key_id) = self.training_session {
            Training::Session(Session {
                account: ACCOUNT,
                key_id,
            })
        } else if self.work_only {
            Training::WorkOnly {
                account: ACCOUNT,
                grant: CAPABILITY,
            }
        } else {
            Training::Submission {
                account: ACCOUNT,
                authority: CAPABILITY,
            }
        }))
    }

    fn service(&self, check: &Check<'_, Review, u64>) -> Result<Authorized<u64, Service>> {
        if let Identity::Job { binding, .. } = check.identity
            && binding.id != [4; 32]
        {
            return Err(Code::PermissionDenied);
        }
        let authority = match check.operation {
            "serve/start" => Service::Provider {
                account: ACCOUNT,
                provider: CAPABILITY,
            },
            "serve/request" | "serve/tab-total" => Service::Tab {
                account: ACCOUNT,
                tab: CAPABILITY,
            },
            _ => return Err(Code::PermissionDenied),
        };
        Ok(self.allowed(authority))
    }

    fn human(&self, check: &Check<'_, Review, u64>) -> Result<Authorized<u64, Hash>> {
        let Identity::Human(review) = check.identity else {
            panic!("local review was not supplied");
        };
        if review.operation != check.operation || review.anchor != self.anchor {
            return Err(Code::HumanActionRequired);
        }
        Ok(self.allowed(ACCOUNT))
    }

    fn hosted(&self, _: &Check<'_, Review, u64>, _: &u64, _: &Debit) -> Result<Budget> {
        self.consent.clone().ok_or(Code::PermissionDenied)
    }
}

fn caps(requests: u32, fees: u128, spend: u128, a: u128, b: u128) -> Budget {
    let mut budget = Budget {
        requests,
        amounts: Debit::default(),
    };
    budget.amounts.fees = BaseAmount::new(fees);
    budget.amounts.spend = BaseAmount::new(spend);
    budget
        .amounts
        .set_asset(AssetId::new([7; 32]).unwrap().amount(a));
    budget
        .amounts
        .set_asset(AssetId::new([8; 32]).unwrap().amount(b));
    budget
}

fn used<P: Policy>(admission: &Admission<P>) -> Budget {
    admission
        .lock()
        .unwrap()
        .journal
        .usage(GRANT)
        .unwrap()
        .clone()
}

fn hex(hash: Hash) -> String {
    blake3::Hash::from_bytes(hash).to_hex().to_string()
}

fn reference(name: &str) -> String {
    format!(
        r#"{{"id":"{}","bytes":"1","type":"{name}"}}"#,
        hex(CAPABILITY)
    )
}

fn budget(
    account: Hash,
    key_id: u32,
    requests: u32,
    fee_cap: u128,
    spend_cap: u128,
    expiry: u64,
) -> String {
    format!(
        r#"{{"account":"{}","key_id":{key_id},"fee_cap":"{fee_cap}","spend_cap":"{spend_cap}","expiry":"{expiry}","requests":{requests}}}"#,
        hex(account)
    )
}

fn input(operation: &str, budget: &str) -> String {
    let account = hex(ACCOUNT);
    match operation {
        "serve/request" => format!(
            r#"{{"request":{},"quote":{},"unprotected":false,"budget":{budget}}}"#,
            reference("Request"),
            reference("Announcement")
        ),
        "serve/start" => format!(
            r#"{{"account":"{account}","release":{},"price":{{"price_in":"1","price_out":"1"}},"budget":{budget}}}"#,
            reference("Release")
        ),
        "serve/tab-total" => format!(
            r#"{{"tab":"{}","response":{},"budget":{budget}}}"#,
            hex(CAPABILITY),
            reference("Response")
        ),
        "wallet/relay-signed" => format!(
            r#"{{"at":{},"signed":{},"budget":{budget}}}"#,
            at(),
            reference("SignedTx")
        ),
        "wallet/send" => {
            use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
            let action = URL_SAFE_NO_PAD.encode([0; 81]);
            format!(
                r#"{{"submit":{{"at":{},"sender":"{account}","lane":0,"nonce":"0","max_base_fee":"0","tip":"0","unit_limit":"0","valid_until":"20","sponsor":null,"payer_proof":null,"memo":"","budget":{budget}}},"action":"{action}"}}"#,
                at()
            )
        }
        "work/build" => format!(
            r#"{{"agent":{{"source":{{"head":true}},"profile":"test","budget":{budget},"signals":0}}}}"#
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
        _ => panic!("missing test input"),
    }
}

fn at() -> String {
    format!(
        r#"{{"network":7,"fork":42,"height":"10","block_id":"{}"}}"#,
        hex([5; 32])
    )
}

fn bearer(secret: &str) -> Caller<'static, '_, Review> {
    Caller::Bearer {
        invoking: INVOKER,
        secret,
    }
}

fn attempt(id: u8, kind: Effect) -> Attempt {
    Attempt::Work {
        id: AttemptId([id; 32]),
        effect: EffectId([9; 32]),
        kind,
    }
}

fn denied<T>(result: Result<T>, code: Code) {
    assert_eq!(result.err(), Some(code));
}

fn instrument(permit: EffectPermit<'_, TestPolicy>, calls: &AtomicUsize) -> Result<()> {
    permit.execute(|_, _, _| {
        calls.fetch_add(1, Relaxed);
        Ok(())
    })
}

#[test]
fn mcp_default_denies_before_sign() {
    for (client, hosting) in [
        (Client::Mcp, Hosting::Standalone),
        (Client::Cli, Hosting::Hosted),
    ] {
        let fixture = Fixture::new();
        let admission = fixture.start(TestPolicy::new(3), hosting);
        let invoking = Invoker { client, ..INVOKER };
        let (_, secret) = fixture.attach_client(&admission, OPS, invoking);
        let caller = || Caller::Bearer {
            invoking,
            secret: &secret,
        };
        admission
            .admit(caller(), "chain/head", b"{}", Attempt::Read)
            .unwrap()
            .execute(|_, _, _| Ok(()))
            .unwrap();

        let send = input("wallet/send", &budget(ACCOUNT, 0, 3, 100, 100, 20));
        denied(
            admission.admit(
                caller(),
                "wallet/send",
                send.as_bytes(),
                attempt(1, Effect::Signature),
            ),
            Code::HumanActionRequired,
        );
        for (operation, body, attempt) in [
            ("node/status", "{}".to_owned(), Attempt::Read),
            ("node/stop", "{}".to_owned(), attempt(2, Effect::Local)),
            (
                "bounty/tokenize",
                r#"{"text":"sample","store":true}"#.to_owned(),
                Attempt::Read,
            ),
            (
                "jobs/page",
                format!(r#"{{"job_id":"{}"}}"#, hex([4; 32])),
                Attempt::Read,
            ),
        ] {
            denied(
                admission.admit(caller(), operation, body.as_bytes(), attempt),
                Code::HumanActionRequired,
            );
        }
        assert_eq!(
            admission
                .lock()
                .unwrap()
                .policy
                .session_checks
                .load(Relaxed),
            0
        );
        assert_eq!(used(&admission), Budget::default());
    }
}

/// Each money-sensitive role through a scoped bearer of every client kind
/// and hosting mode. Only the local CLI's own standalone bearer runs without
/// a decision. Every other one answers human-action-required before the
/// session check, a reservation or a start. A fresh one-use decision lets a
/// dashboard bearer through exactly once.
#[test]
fn money_from_scoped_bearers_waits_for_a_decision_except_the_local_cli() {
    const MONEY: [(&str, Effect); 8] = [
        ("wallet/send", Effect::Signature),
        ("wallet/relay-signed", Effect::Filing),
        ("work/build", Effect::Work),
        ("work/commit", Effect::Filing),
        ("work/reveal", Effect::Filing),
        ("serve/start", Effect::Local),
        ("serve/request", Effect::ExternalRequest),
        ("serve/tab-total", Effect::Signature),
    ];
    let body = |operation| input(operation, &budget(ACCOUNT, 0, 10, 100, 100, 20));
    let session_checks = |admission: &Admission<TestPolicy>| {
        let state = admission.lock().unwrap();
        state.policy.session_checks.load(Relaxed)
    };
    for (client, hosting) in [
        (Client::Dashboard, Hosting::Standalone),
        (Client::Dashboard, Hosting::Hosted),
        (Client::Mcp, Hosting::Standalone),
        (Client::Mcp, Hosting::Hosted),
        (Client::Cli, Hosting::Hosted),
        (Client::Cli, Hosting::Standalone),
    ] {
        let fixture = Fixture::new();
        let admission = fixture.start(TestPolicy::new(10), hosting);
        let invoking = Invoker { client, ..INVOKER };
        let (_, secret) = fixture.attach_client(&admission, OPS, invoking);
        let calls = AtomicUsize::new(0);
        let direct = client == Client::Cli && hosting == Hosting::Standalone;
        let case = |operation| format!("{} {operation}", client.as_str());
        for (id, (operation, kind)) in (1..).zip(MONEY) {
            let row = OperationCodec::new(operation).unwrap().operation();
            assert!(row.money_sensitive, "{operation}");
            let result = admission
                .admit(
                    Caller::Bearer {
                        invoking,
                        secret: &secret,
                    },
                    operation,
                    body(operation).as_bytes(),
                    attempt(id, kind),
                )
                .and_then(|permit| instrument(permit, &calls));
            if direct {
                result.unwrap_or_else(|code| panic!("{}: {code:?}", case(operation)));
            } else {
                assert_eq!(
                    result.err(),
                    Some(Code::HumanActionRequired),
                    "{}",
                    case(operation)
                );
            }
        }
        let started = if direct { MONEY.len() } else { 0 };
        assert_eq!(calls.load(Relaxed), started, "{}", client.as_str());
        assert_eq!(used(&admission).requests as usize, started);
        if !direct {
            assert_eq!(session_checks(&admission), 0, "{}", client.as_str());
            assert_eq!(used(&admission), Budget::default());
        }
    }

    let fixture = Fixture::new();
    let admission = fixture.start(TestPolicy::new(10), Hosting::Standalone);
    let (_, secret) = fixture.attach_client(&admission, OPS, DASHBOARD);
    let send = body("wallet/send");
    let sign = |id| attempt(id, Effect::Signature);
    let calls = AtomicUsize::new(0);
    let caller = || Caller::Bearer {
        invoking: DASHBOARD,
        secret: &secret,
    };
    denied(
        admission.admit(caller(), "wallet/send", send.as_bytes(), sign(1)),
        Code::HumanActionRequired,
    );
    // The unsigned preview reserves and starts nothing.
    let review = admission
        .review_operation(caller(), "wallet/send", send.as_bytes(), sign(1))
        .unwrap();
    assert_eq!(used(&admission), Budget::default());
    let now = fixture.time.load(Relaxed);
    let reference = decision::issue(
        &fixture.config,
        review.binding().unwrap(),
        now + 100,
        || Ok(now),
    )
    .unwrap();
    let decided = |id| {
        let caller = Caller::Decided {
            invoking: DASHBOARD,
            secret: &secret,
            decision: &reference,
        };
        admission
            .admit(caller, "wallet/send", send.as_bytes(), sign(id))
            .and_then(|permit| instrument(permit, &calls))
    };
    decided(2).unwrap();
    denied(decided(3), Code::StaleReference);
    denied(
        admission.admit(caller(), "wallet/send", send.as_bytes(), sign(4)),
        Code::HumanActionRequired,
    );
    assert_eq!(calls.load(Relaxed), 1);
    assert_eq!(used(&admission).requests, 1);
}

#[test]
fn approval_expiring_after_admission_refuses_handoff() {
    let fixture = Fixture::new();
    let admission = fixture.start(TestPolicy::new(3), Hosting::Standalone);
    let invoking = Invoker {
        client: Client::Mcp,
        ..INVOKER
    };
    let (_, secret) = fixture.attach_client(&admission, OPS, invoking);
    let operation = "node/stop";
    let body = b"{}";
    let effect = attempt(1, Effect::Local);
    let review = admission
        .review_operation(
            Caller::Bearer {
                invoking,
                secret: &secret,
            },
            operation,
            body,
            effect,
        )
        .unwrap();
    let expires_ms = 1_010;
    let reference = decision::issue(
        &fixture.config,
        review.binding().unwrap(),
        expires_ms,
        || Ok(fixture.time.load(Relaxed)),
    )
    .unwrap();
    let caller = || Caller::Decided {
        invoking,
        secret: &secret,
        decision: &reference,
    };
    let permit = admission.admit(caller(), operation, body, effect).unwrap();
    fixture.time.store(expires_ms, Relaxed);
    denied(
        permit.execute::<()>(|_, _, _| panic!("expired approval started")),
        Code::Unauthenticated,
    );
    denied(
        admission.admit(caller(), operation, body, effect),
        Code::StaleReference,
    );
}

#[test]
fn approved_local_job_redeems_once_as_the_reviewed_attempt() {
    const LOCAL: &str = r#"["jobs/cancel"]"#;
    let fixture = Fixture::with_operations(LOCAL);
    let policy = || {
        let mut policy = TestPolicy::new(3);
        policy.attempt_grant = true;
        policy
    };
    let invoking = Invoker {
        client: Client::Mcp,
        ..INVOKER
    };
    let operation = "jobs/cancel";
    let body = format!(r#"{{"job_id":"{}"}}"#, hex([4; 32]));
    let local = |n: u8| Attempt::Work {
        id: AttemptId([n; 32]),
        effect: EffectId([n.wrapping_add(100); 32]),
        kind: Effect::Local,
    };
    let approve = |admission: &Admission<TestPolicy>, secret: &str, attempt: Attempt| {
        let review = admission
            .review_operation(
                Caller::Bearer { invoking, secret },
                operation,
                body.as_bytes(),
                attempt,
            )
            .unwrap();
        let reviewed: serde_json::Value =
            serde_json::from_slice(&review.encode().unwrap()).unwrap();
        let grant = reviewed["terms"]["checked"]["charge"]["accounting_grant"]
            .as_str()
            .unwrap()
            .to_owned();
        let reference = decision::issue(&fixture.config, review.binding().unwrap(), 1_500, || {
            Ok(fixture.time.load(Relaxed))
        })
        .unwrap();
        (reference, grant)
    };
    let admission = fixture.start(policy(), Hosting::Standalone);
    let (handle, secret) = fixture.attach_client(&admission, LOCAL, invoking);
    let redeem = |admission: &Admission<TestPolicy>,
                  secret: &str,
                  decision: &str,
                  raw: &str,
                  fresh: Attempt| {
        let caller = Caller::Decided {
            invoking,
            secret,
            decision,
        };
        admission
            .admit(caller, operation, raw.as_bytes(), fresh)
            .map(|permit| {
                let charge = permit.charged.as_ref().expect("a local reservation");
                let started = (charge.id, charge.reservation.effect, charge.grant);
                permit.execute(|_, _, _| Ok(())).unwrap();
                started
            })
    };

    // Each review has its own attempt and so its own per-attempt grant.
    let (first, first_grant) = approve(&admission, &secret, local(1));
    let (unused, unused_grant) = approve(&admission, &secret, local(2));
    assert_ne!(first_grant, unused_grant);

    // The request arrives with a fresh attempt and starts the reviewed one.
    let (attempt, effect, grant) = redeem(&admission, &secret, &first, &body, local(3)).unwrap();
    assert_eq!(attempt, AttemptId([1; 32]));
    assert_eq!(effect, EffectId([101; 32]));
    assert_eq!(hex(grant.0), first_grant);
    denied(
        redeem(&admission, &secret, &first, &body, local(4)),
        Code::StaleReference,
    );

    // A changed field consumes the decision without an effect.
    let changed = format!(r#"{{"job_id":"{}"}}"#, hex([5; 32]));
    denied(
        redeem(&admission, &secret, &unused, &changed, local(5)),
        Code::StaleReference,
    );
    denied(
        redeem(&admission, &secret, &unused, &body, local(6)),
        Code::StaleReference,
    );

    let (expired, _) = approve(&admission, &secret, local(7));
    fixture.time.store(1_500, Relaxed);
    denied(
        redeem(&admission, &secret, &expired, &body, local(8)),
        Code::StaleReference,
    );
    fixture.time.store(1_000, Relaxed);

    // A changed host scope no longer matches the reviewed grant terms.
    let (rescoped, _) = approve(&admission, &secret, local(9));
    let grants = ["cli", "mcp", "dashboard"].map(|client| {
        serde_json::json!({"principal":"operator","client":client,"network":7,"fork":42,
            "operations":["jobs/cancel","node/status"]})
    });
    private::replace(
        &fixture.config,
        POLICY_FILE,
        serde_json::json!({"version":1,"grants":grants})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    denied(
        redeem(&admission, &secret, &rescoped, &body, local(10)),
        Code::StaleReference,
    );

    let (revoked, _) = approve(&admission, &secret, local(11));
    let bootstrap = Auth::read_bootstrap(&fixture.data).unwrap();
    let reply = admission
        .update(|auth, _| {
            control(
                auth,
                1,
                Peer::test_launcher(invoking),
                &bootstrap,
                &format!(r#"{{"id":"{}"}}"#, handle.as_str()),
            )
        })
        .unwrap();
    assert_eq!(reply.get("ok").and_then(Value::as_bool), Some(true));
    denied(
        redeem(&admission, &secret, &revoked, &body, local(12)),
        Code::Unauthenticated,
    );

    // A restart invalidates pending decisions and keeps spent counters (spec
    // 16, Admission and launch). The used decision stays stale. The pending
    // one was reviewed on the previous daemon instance, so it is stale too and
    // starts nothing.
    let (_, secret) = fixture.attach_client(&admission, LOCAL, invoking);
    let (pending, pending_grant) = approve(&admission, &secret, local(13));
    let spent = GrantId(*blake3::Hash::from_hex(&first_grant).unwrap().as_bytes());
    let counted = admission
        .lock()
        .unwrap()
        .journal
        .usage(spent)
        .unwrap()
        .clone();
    drop(admission);
    let admission = fixture.reopen(policy(), Hosting::Standalone);
    let (_, secret) = fixture.attach_client(&admission, LOCAL, invoking);
    assert_eq!(
        admission.lock().unwrap().journal.usage(spent).unwrap(),
        &counted
    );
    for (reference, fresh) in [(&first, local(14)), (&pending, local(15))] {
        denied(
            redeem(&admission, &secret, reference, &body, fresh),
            Code::StaleReference,
        );
    }
    let pending_grant = GrantId(*blake3::Hash::from_hex(&pending_grant).unwrap().as_bytes());
    assert!(matches!(
        admission.lock().unwrap().journal.usage(pending_grant),
        Err(journal::Error::UnknownGrant)
    ));

    // A review on the new instance redeems once as its reviewed attempt.
    let (renewed, renewed_grant) = approve(&admission, &secret, local(16));
    let decisions = "operation-decisions.json";
    let saved = private::read_config(&fixture.config, decisions, 64 * 1024).unwrap();
    let (attempt, _, grant) = redeem(&admission, &secret, &renewed, &body, local(17)).unwrap();
    assert_eq!(attempt, AttemptId([16; 32]));
    assert_eq!(hex(grant.0), renewed_grant);
    denied(
        redeem(&admission, &secret, &renewed, &body, local(18)),
        Code::StaleReference,
    );

    // A decision record restored after its use starts no second effect. Its
    // reviewed attempt is already recorded.
    private::replace(&fixture.config, decisions, &saved).unwrap();
    denied(
        redeem(&admission, &secret, &renewed, &body, local(19)),
        Code::PermissionDenied,
    );
    // Only the redeemed attempts reached their accounting grants.
    let unused = GrantId(*blake3::Hash::from_hex(&unused_grant).unwrap().as_bytes());
    assert!(matches!(
        admission.lock().unwrap().journal.usage(unused),
        Err(journal::Error::UnknownGrant)
    ));
}

#[test]
fn manifest_scope_roles_and_unregistered_effects_fail_before_execution() {
    let fixture = Fixture::new();
    let admission = fixture.start(TestPolicy::new(3), Hosting::Standalone);
    let (_, secret) = fixture.attach(&admission, OPS);
    let (_, reader) = fixture.attach(&admission, r#"["node/status"]"#);
    let calls = AtomicUsize::new(0);

    for (secret, operation, raw, effect, expected) in [
        (
            &reader,
            "node/stop",
            "{}".into(),
            attempt(1, Effect::Local),
            Code::PermissionDenied,
        ),
        (
            &secret,
            "node/stop",
            "{}".into(),
            attempt(1, Effect::Unknown),
            Code::PermissionDenied,
        ),
        (
            &secret,
            "node/stop",
            "{}".into(),
            attempt(1, Effect::Payment),
            Code::PermissionDenied,
        ),
        (
            &secret,
            "node/stop",
            "{}".into(),
            Attempt::Read,
            Code::PermissionDenied,
        ),
        (
            &secret,
            "node/status",
            "{}".into(),
            attempt(1, Effect::ExternalRequest),
            Code::PermissionDenied,
        ),
        (
            &secret,
            "node/typo",
            "{}".into(),
            Attempt::Read,
            Code::InvalidArgument,
        ),
        (
            &secret,
            "node/status",
            r#"{"limit":1}"#.into(),
            Attempt::Read,
            Code::InvalidArgument,
        ),
        (
            &secret,
            "wallet/submit",
            format!(r#"{{"signed":{}}}"#, reference("SignedTx")),
            attempt(1, Effect::Filing),
            Code::HumanActionRequired,
        ),
        (
            &secret,
            "jobs/status",
            format!(r#"{{"job_id":"{}"}}"#, hex([0; 32])),
            Attempt::Read,
            Code::PermissionDenied,
        ),
    ] {
        denied(
            admission
                .admit(bearer(secret), operation, raw.as_bytes(), effect)
                .and_then(|permit| instrument(permit, &calls)),
            expected,
        );
    }
    assert_eq!(calls.load(Relaxed), 0);
    assert_eq!(used(&admission), Budget::default());

    instrument(
        admission
            .admit(
                bearer(&secret),
                "node/stop",
                b"{}",
                attempt(1, Effect::Local),
            )
            .unwrap(),
        &calls,
    )
    .unwrap();
    assert_eq!(calls.load(Relaxed), 1);

    let raw = format!(r#"{{"proposal":"{}","at":{}}}"#, hex(CAPABILITY), at());
    let review = Review {
        operation: "upgrade/reject",
        anchor: 1,
    };
    instrument(
        admission
            .admit(
                Caller::Human(&review),
                "upgrade/reject",
                raw.as_bytes(),
                attempt(2, Effect::Local),
            )
            .unwrap(),
        &calls,
    )
    .unwrap();
    assert_eq!(used(&admission).requests, 2);
    admission
        .update(|_, policy| policy.debit.fees = BaseAmount::new(1))
        .unwrap();
    denied(
        admission
            .admit(
                Caller::Human(&review),
                "upgrade/reject",
                raw.as_bytes(),
                attempt(3, Effect::Local),
            )
            .and_then(|permit| instrument(permit, &calls)),
        Code::PermissionDenied,
    );
    assert_eq!(calls.load(Relaxed), 2);
}

/// A closed profile answers an approved principal with unsupported
/// after the scope check and before authority, reservation or execution.
#[test]
fn closed_profiles_refuse_before_authority_or_reservation() {
    let fixture = Fixture::new();
    let mut policy = TestPolicy::new(3);
    policy.closed = true;
    let admission = fixture.start(policy, Hosting::Standalone);
    let (_, secret) = fixture.attach(&admission, OPS);
    let (_, reader) = fixture.attach(&admission, r#"["node/status"]"#);
    let calls = AtomicUsize::new(0);
    let budget = budget(ACCOUNT, 0, 2, 100, 100, 20);
    let admit = |secret: &str, operation, id, kind| {
        admission
            .admit(
                bearer(secret),
                operation,
                input(operation, &budget).as_bytes(),
                attempt(id, kind),
            )
            .and_then(|permit| instrument(permit, &calls))
    };
    for (operation, kind) in [
        ("serve/start", Effect::Local),
        ("serve/request", Effect::ExternalRequest),
    ] {
        denied(admit(&reader, operation, 1, kind), Code::PermissionDenied);
        denied(admit(&secret, operation, 1, kind), Code::Unsupported);
    }
    assert_eq!(calls.load(Relaxed), 0);
    assert_eq!(used(&admission), Budget::default());

    // The same fixture with the profile enabled authorizes and charges.
    admission.update(|_, policy| policy.closed = false).unwrap();
    admit(&secret, "serve/request", 2, Effect::ExternalRequest).unwrap();
    assert_eq!(calls.load(Relaxed), 1);
    assert_eq!(used(&admission).requests, 1);
}

#[test]
fn session_zero_is_verified_and_fixed_authorities_require_unused_zero() {
    let fixture = Fixture::new();
    let mut policy = TestPolicy::new(10);
    policy.session = None;
    let admission = fixture.start(policy, Hosting::Standalone);
    let (_, secret) = fixture.attach(&admission, OPS);
    let calls = AtomicUsize::new(0);
    let run = |operation, account, key_id, id, effect| {
        let raw = input(operation, &budget(account, key_id, 10, 100, 100, 20));
        admission
            .admit(
                bearer(&secret),
                operation,
                raw.as_bytes(),
                attempt(id, effect),
            )
            .and_then(|permit| instrument(permit, &calls))
    };

    denied(
        run("wallet/relay-signed", ACCOUNT, 0, 0, Effect::Filing),
        Code::HumanActionRequired,
    );
    admission
        .update(|_, policy| policy.session = Some(7))
        .unwrap();
    denied(
        run("wallet/relay-signed", ACCOUNT, 0, 0, Effect::Filing),
        Code::PermissionDenied,
    );
    denied(
        run("wallet/relay-signed", [0; 32], 7, 0, Effect::Filing),
        Code::PermissionDenied,
    );
    denied(
        run("wallet/relay-signed", ACCOUNT, 7, 0, Effect::Signature),
        Code::PermissionDenied,
    );
    run("wallet/relay-signed", ACCOUNT, 7, 0, Effect::Filing).unwrap();
    admission
        .update(|_, policy| policy.session = Some(0))
        .unwrap();
    run("wallet/send", ACCOUNT, 0, 1, Effect::Filing).unwrap();

    for (id, (operation, effect)) in [
        ("work/build", Effect::Work),
        ("work/commit", Effect::Filing),
        ("work/reveal", Effect::Filing),
        ("serve/start", Effect::Local),
        ("serve/tab-total", Effect::Signature),
    ]
    .into_iter()
    .enumerate()
    {
        let id = (id + 2) as u8;
        denied(
            run(operation, ACCOUNT, 7, id, effect),
            Code::InvalidArgument,
        );
        run(operation, ACCOUNT, 0, id, effect).unwrap();
    }
    denied(
        run("work/build", ACCOUNT, 0, 8, Effect::Payment),
        Code::PermissionDenied,
    );
    admission
        .update(|_, policy| policy.debit.spend = BaseAmount::new(1))
        .unwrap();
    denied(
        run("work/build", ACCOUNT, 0, 8, Effect::Work),
        Code::PermissionDenied,
    );

    admission
        .update(|_, policy| {
            policy.debit = Debit::default();
            policy.work_only = false;
        })
        .unwrap();
    denied(
        run("work/reveal", ACCOUNT, 0, 8, Effect::Signature),
        Code::PermissionDenied,
    );
    admission
        .update(|_, policy| policy.training_session = Some(6))
        .unwrap();
    denied(
        run("work/reveal", ACCOUNT, 0, 8, Effect::Signature),
        Code::PermissionDenied,
    );
    run("work/reveal", ACCOUNT, 6, 8, Effect::Signature).unwrap();
    admission
        .update(|_, policy| policy.training_session = Some(0))
        .unwrap();
    run("work/reveal", ACCOUNT, 0, 9, Effect::Signature).unwrap();

    assert_eq!(calls.load(Relaxed), 9);
    assert_eq!(used(&admission).requests, 9);
}

#[test]
#[allow(unsafe_code)]
fn fork_does_not_keep_dropped_data_lock() {
    use std::{
        io::{Read, Write},
        os::unix::process::CommandExt,
        process::Command,
    };

    let fixture = Fixture::new();
    let admission = fixture.start(TestPolicy::new(5), Hosting::Hosted);
    let (mut ready, child_ready) = std::io::pipe().unwrap();
    let (child_gate, mut gate) = std::io::pipe().unwrap();
    let exec = thread::spawn(move || {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "exit 0"]);
        // Only async-signal-safe read and write calls run between fork and exec.
        unsafe {
            cmd.pre_exec(move || {
                rustix::io::write(&child_ready, &[1])?;
                rustix::io::read(&child_gate, &mut [0])?;
                Ok(())
            });
        }
        cmd.status().unwrap()
    });
    let mut byte = [0];
    ready.read_exact(&mut byte).unwrap();
    drop(admission);
    // The data lock unlocks its open file description before close, so a
    // child paused before exec no longer holds the lock.
    let immediate = Auth::lock_data(&fixture.data, &fixture.config);
    gate.write_all(&[1]).unwrap();
    assert!(immediate.is_ok());
    drop(immediate);
    let _reopened = fixture.reopen(TestPolicy::new(5), Hosting::Hosted);
    assert!(exec.join().unwrap().success());
}

#[test]
fn timeout_retry_and_reopen_share_the_same_two_requests_across_handles() {
    let fixture = Fixture::new();
    let admission = fixture.start(TestPolicy::new(5), Hosting::Hosted);
    let first = fixture.browser(&admission);
    let second = fixture.browser(&admission);
    let body = input("serve/request", &budget(ACCOUNT, 0, 2, 100, 100, 20));
    let calls = AtomicUsize::new(0);
    let packets = AtomicUsize::new(0);
    let permit = admission
        .admit(
            first.caller(),
            "serve/request",
            body.as_bytes(),
            attempt(1, Effect::ExternalRequest),
        )
        .unwrap();
    assert_eq!(used(&admission).requests, 1);
    let (permit, ()) = permit
        .prepare(|_| {
            assert_eq!(used(&admission).requests, 1);
            Ok(())
        })
        .unwrap();

    denied(
        permit.execute::<()>(|_, _, _| {
            calls.fetch_add(1, Relaxed);
            for _ in 0..2 {
                packets.fetch_add(1, Relaxed); // Initial packet and same-attempt retransmission.
            }
            Err(Code::Unavailable) // The response timed out after starting the effect.
        }),
        Code::Unavailable,
    );
    assert_eq!(packets.load(Relaxed), 2);
    assert_eq!(used(&admission).requests, 1);
    let send = |caller, id| {
        admission
            .admit(
                caller,
                "serve/request",
                body.as_bytes(),
                attempt(id, Effect::ExternalRequest),
            )
            .and_then(|permit| instrument(permit, &calls))
    };
    denied(send(first.caller(), 1), Code::PermissionDenied);
    let job = |net, grant| Caller::Job {
        invoking: DASHBOARD,
        handle: &second.id,
        binding: JobBinding {
            id: [4; 32],
            net,
            grant: Some(grant),
            hosting: Hosting::Hosted,
        },
    };
    let net = Net::new(7, 42).unwrap();
    denied(send(job(net, GrantId([22; 32])), 2), Code::PermissionDenied);
    denied(
        send(job(Net::new(7, 43).unwrap(), GRANT), 2),
        Code::WrongBranch,
    );
    send(job(net, GRANT), 2).unwrap();
    denied(send(second.caller(), 3), Code::LimitExceeded);

    let page = format!(r#"{{"job_id":"{}"}}"#, hex([4; 32]));
    for (operation, raw) in [
        ("node/status", "{}"),
        ("node/peers", r#"{"limit":1}"#),
        ("jobs/page", &page),
    ] {
        let permit = admission
            .admit(second.caller(), operation, raw.as_bytes(), Attempt::Read)
            .unwrap();
        permit.execute(|_, _, _| Ok(())).unwrap();
    }
    OperationCodec::new("serve/request")
        .unwrap()
        .decode_request(body.as_bytes())
        .unwrap();
    assert_eq!(calls.load(Relaxed), 2);
    assert_eq!(used(&admission).requests, 2);
    drop(admission);

    let restarted = fixture.reopen(TestPolicy::new(5), Hosting::Hosted);
    denied(
        restarted.admit(second.caller(), "node/status", b"{}", Attempt::Read),
        Code::Unauthenticated,
    );
    let new_session = fixture.browser(&restarted);
    denied(
        restarted
            .admit(
                new_session.caller(),
                "serve/request",
                body.as_bytes(),
                attempt(3, Effect::ExternalRequest),
            )
            .and_then(|permit| instrument(permit, &calls)),
        Code::LimitExceeded,
    );
    assert_eq!(calls.load(Relaxed), 2);
    assert_eq!(used(&restarted).requests, 2);
}

#[test]
fn initial_effect_is_counted_once_and_additional_effects_are_separate() {
    let fixture = Fixture::new();
    let mut policy = TestPolicy::new(5);
    policy.work_only = false;
    let admission = fixture.start(policy, Hosting::Standalone);
    let (_, secret) = fixture.attach(&admission, OPS);
    let calls = AtomicUsize::new(0);
    for (i, (operation, kind)) in [
        ("work/build", Effect::Work),
        ("serve/tab-total", Effect::Signature),
        ("serve/request", Effect::ExternalRequest),
        ("work/reveal", Effect::Filing),
        ("serve/request", Effect::Payment),
    ]
    .into_iter()
    .enumerate()
    {
        let raw = input(operation, &budget(ACCOUNT, 0, 5, 100, 100, 20));
        let permit = admission
            .admit(
                bearer(&secret),
                operation,
                raw.as_bytes(),
                attempt(i as u8, kind),
            )
            .unwrap();
        assert_eq!(used(&admission).requests, (i + 1) as u32);
        let (permit, ()) = permit.prepare(|_| Ok(())).unwrap();
        instrument(permit, &calls).unwrap();
        assert_eq!(used(&admission).requests, (i + 1) as u32);
    }
    assert_eq!(calls.load(Relaxed), 5);
}

#[test]
fn intersects_local_hosted_and_submitted_cumulative_limits_in_exact_units() {
    let fixture = Fixture::new();
    let mut policy = TestPolicy::new(8);
    policy.limits = caps(8, 5, 90, 90, 5);
    policy.consent = Some(caps(2, 90, 5, 5, 90));
    policy.debit = caps(0, 3, 3, 3, 3).amounts;
    let admission = fixture.start(policy, Hosting::Hosted);
    let browser = fixture.browser(&admission);
    let body = input("serve/request", &budget(ACCOUNT, 0, 8, 90, 90, 20));
    let calls = AtomicUsize::new(0);
    let run = |body: &str, id| {
        admission
            .admit(
                browser.caller(),
                "serve/request",
                body.as_bytes(),
                attempt(id, Effect::ExternalRequest),
            )
            .and_then(|permit| instrument(permit, &calls))
    };

    for narrow in [
        budget(ACCOUNT, 0, 8, 2, 90, 20),
        budget(ACCOUNT, 0, 8, 90, 2, 20),
    ] {
        denied(
            run(&input("serve/request", &narrow), 1),
            Code::LimitExceeded,
        );
    }
    assert_eq!(used(&admission), Budget::default());
    run(&body, 1).unwrap();
    let first = used(&admission);
    assert_eq!(first, caps(1, 3, 3, 3, 3));

    let mut missing_asset = Debit::default();
    missing_asset.set_asset(AssetId::new([10; 32]).unwrap().amount(1));
    for debit in [
        caps(0, 3, 0, 0, 0).amounts,
        caps(0, 0, 3, 0, 0).amounts,
        caps(0, 0, 0, 3, 0).amounts,
        caps(0, 0, 0, 0, 3).amounts,
        missing_asset,
    ] {
        admission.update(|_, policy| policy.debit = debit).unwrap();
        denied(run(&body, 2), Code::LimitExceeded);
        assert_eq!(used(&admission), first);
    }
    admission
        .update(|_, policy| policy.debit = caps(0, 2, 2, 2, 2).amounts)
        .unwrap();
    run(&body, 2).unwrap();
    admission
        .update(|_, policy| policy.debit = Debit::default())
        .unwrap();
    denied(run(&body, 3), Code::LimitExceeded);
    assert_eq!(used(&admission), caps(2, 5, 5, 5, 5));
    assert_eq!(calls.load(Relaxed), 2);
}

#[derive(Clone, Copy, Debug)]
enum Transition {
    Revoke,
    Domain,
    Anchor,
    Consent,
    HandleExpiry,
    BudgetExpiry,
    Closed,
    Exhausted,
    ChangedDebit,
}

#[test]
fn transitions_after_preparation_stop_the_effect_and_keep_the_reservation() {
    for (transition, code) in [
        (Transition::Revoke, Code::Unauthenticated),
        (Transition::Domain, Code::WrongBranch),
        (Transition::Anchor, Code::StaleReference),
        (Transition::Consent, Code::PermissionDenied),
        (Transition::HandleExpiry, Code::Unauthenticated),
        (Transition::BudgetExpiry, Code::Expired),
        (Transition::Closed, Code::PermissionDenied),
        (Transition::Exhausted, Code::LimitExceeded),
        (Transition::ChangedDebit, Code::PermissionDenied),
    ] {
        let fixture = Fixture::new();
        let admission = fixture.start(TestPolicy::new(4), Hosting::Hosted);
        let browser = fixture.browser(&admission);
        let other = fixture.browser(&admission);
        let calls = AtomicUsize::new(0);
        let body = input("serve/request", &budget(ACCOUNT, 0, 1, 100, 100, 18));
        let permit = admission
            .admit(
                browser.caller(),
                "serve/request",
                body.as_bytes(),
                attempt(1, Effect::ExternalRequest),
            )
            .unwrap();
        let prepared = Barrier::new(2);
        let changed = Barrier::new(2);
        thread::scope(|scope| {
            let effect = scope.spawn(|| {
                let (permit, ()) = permit.prepare(|_| Ok(())).unwrap();
                prepared.wait();
                changed.wait();
                instrument(permit, &calls)
            });
            prepared.wait();
            match transition {
                Transition::Revoke => {
                    admission
                        .update(|auth, _| {
                            auth.revoke_session(&browser.cookie, &browser.csrf, browser.id.as_str())
                        })
                        .unwrap()
                        .unwrap();
                }
                Transition::Domain => admission
                    .update(|auth, _| auth.set_active_net(Net::new(7, 43).unwrap()))
                    .unwrap(),
                Transition::Anchor => admission.update(|_, policy| policy.anchor += 1).unwrap(),
                Transition::Consent => admission.update(|_, policy| policy.consent = None).unwrap(),
                Transition::HandleExpiry => fixture.time.store(2_000, Relaxed),
                Transition::BudgetExpiry => {
                    admission.update(|_, policy| policy.height = 18).unwrap()
                }
                Transition::Closed => {
                    admission.close_grant(GRANT).unwrap();
                    admission.compact().unwrap();
                }
                Transition::Exhausted => {
                    let wider = input("serve/request", &budget(ACCOUNT, 0, 4, 100, 100, 20));
                    let second = admission
                        .admit(
                            other.caller(),
                            "serve/request",
                            wider.as_bytes(),
                            attempt(2, Effect::ExternalRequest),
                        )
                        .unwrap();
                    second.execute(|_, _, _| Ok(())).unwrap();
                }
                Transition::ChangedDebit => admission
                    .update(|_, policy| policy.debit.fees = BaseAmount::new(1))
                    .unwrap(),
            }
            changed.wait();
            assert_eq!(effect.join().unwrap(), Err(code), "{transition:?}");
        });
        assert_eq!(calls.load(Relaxed), 0, "{transition:?}");
        assert_eq!(
            used(&admission).requests,
            if matches!(transition, Transition::Exhausted) {
                2
            } else {
                1
            },
        );
    }
}

#[test]
fn concurrent_handles_compete_for_one_durable_reservation() {
    let fixture = Fixture::new();
    let admission = fixture.start(TestPolicy::new(1), Hosting::Standalone);
    let (_, first) = fixture.attach(&admission, OPS);
    let (_, second) = fixture.attach(&admission, OPS);
    let body = input("serve/request", &budget(ACCOUNT, 0, 1, 100, 100, 20));
    let ready = Barrier::new(2);
    let calls = AtomicUsize::new(0);
    thread::scope(|scope| {
        let run = |secret: &str, id| {
            ready.wait();
            admission
                .admit(
                    bearer(secret),
                    "serve/request",
                    body.as_bytes(),
                    attempt(id, Effect::ExternalRequest),
                )
                .and_then(|permit| instrument(permit, &calls))
        };
        let a = scope.spawn(move || run(&first, 1));
        let b = scope.spawn(move || run(&second, 2));
        let a = a.join().unwrap();
        let b = b.join().unwrap();
        assert!(matches!(
            (a, b),
            (Ok(()), Err(Code::LimitExceeded)) | (Err(Code::LimitExceeded), Ok(()))
        ));
    });
    assert_eq!(calls.load(Relaxed), 1);
    assert_eq!(used(&admission).requests, 1);
}

#[test]
fn policy_without_an_effect_owner_fails_closed() {
    struct Unbound;
    impl Policy for Unbound {
        type Intent = ();
        type HumanReview = Review;

        fn height(&self) -> Result<WorkHeight> {
            Ok(WorkHeight::new(10))
        }
    }

    let fixture = Fixture::new();
    let admission = fixture.start(Unbound, Hosting::Standalone);
    let (_, secret) = fixture.attach(&admission, OPS);
    denied(
        admission.admit(bearer(&secret), "node/status", b"{}", Attempt::Read),
        Code::PermissionDenied,
    );
    let raw = input("serve/tab-total", &budget(ACCOUNT, 0, 1, 100, 100, 20));
    denied(
        admission.admit(
            bearer(&secret),
            "serve/tab-total",
            raw.as_bytes(),
            attempt(1, Effect::Signature),
        ),
        Code::HumanActionRequired,
    );
    // A closed profile answers first under the default hooks.
    let raw = input("serve/request", &budget(ACCOUNT, 0, 1, 100, 100, 20));
    denied(
        admission.admit(
            bearer(&secret),
            "serve/request",
            raw.as_bytes(),
            attempt(1, Effect::ExternalRequest),
        ),
        Code::Unsupported,
    );
    assert_eq!(used(&admission), Budget::default());
}

#[test]
fn installed_handle_and_budget_expire_exclusively_before_any_work() {
    let fixture = Fixture::new();
    let admission = fixture.start(TestPolicy::new(1), Hosting::Standalone);
    let (_, secret) = fixture.attach(&admission, OPS);
    let raw = input("serve/request", &budget(ACCOUNT, 0, 1, 100, 100, 30));
    let calls = AtomicUsize::new(0);
    let run = || {
        admission
            .admit(
                bearer(&secret),
                "serve/request",
                raw.as_bytes(),
                attempt(1, Effect::ExternalRequest),
            )
            .and_then(|permit| instrument(permit, &calls))
    };
    admission.update(|_, policy| policy.height = 20).unwrap();
    fixture.time.store(1_999, Relaxed);
    denied(run(), Code::Expired);
    admission.update(|_, policy| policy.height = 19).unwrap();
    fixture.time.store(2_000, Relaxed);
    denied(run(), Code::Unauthenticated);
    assert_eq!(calls.load(Relaxed), 0);
    assert_eq!(used(&admission), Budget::default());
}

#[test]
fn compaction_retires_final_expiry_and_keeps_reversible_expiry_recoverable() {
    let fixture = Fixture::new();
    let admission = fixture.start(TestPolicy::new(4), Hosting::Standalone);
    let (_, secret) = fixture.attach(&admission, OPS);
    let body = input("serve/request", &budget(ACCOUNT, 0, 4, 100, 100, 30));
    let calls = AtomicUsize::new(0);
    let run = |admission: &Admission<TestPolicy>, secret: &str, id| {
        admission
            .admit(
                bearer(secret),
                "serve/request",
                body.as_bytes(),
                attempt(id, Effect::ExternalRequest),
            )
            .and_then(|permit| instrument(permit, &calls))
    };
    run(&admission, &secret, 1).unwrap();

    admission.update(|_, policy| policy.height = 20).unwrap();
    denied(run(&admission, &secret, 2), Code::Expired);
    admission.compact().unwrap();
    drop(admission);

    let mut policy = TestPolicy::new(4);
    policy.height = 20;
    let admission = fixture.reopen(policy, Hosting::Standalone);
    let (_, secret) = fixture.attach(&admission, OPS);
    assert!(
        admission
            .lock()
            .unwrap()
            .journal
            .reservation(GRANT, AttemptId([1; 32]))
            .unwrap()
            .is_some()
    );
    denied(run(&admission, &secret, 2), Code::Expired);
    admission.update(|_, policy| policy.height = 19).unwrap();
    denied(run(&admission, &secret, 1), Code::PermissionDenied);
    run(&admission, &secret, 2).unwrap();

    admission
        .update(|_, policy| {
            policy.height = 20;
            policy.finalized = WorkHeight::new(20);
        })
        .unwrap();
    admission.compact().unwrap();
    assert!(
        admission
            .lock()
            .unwrap()
            .journal
            .reservation(GRANT, AttemptId([1; 32]))
            .unwrap()
            .is_none()
    );
    drop(admission);

    let admission = fixture.reopen(TestPolicy::new(4), Hosting::Standalone);
    let (_, secret) = fixture.attach(&admission, OPS);
    for id in [1, 3] {
        denied(
            admission
                .admit(
                    bearer(&secret),
                    "serve/request",
                    body.as_bytes(),
                    attempt(id, Effect::ExternalRequest),
                )
                .and_then(|permit| instrument(permit, &calls)),
            Code::PermissionDenied,
        );
    }
    assert_eq!(used(&admission).requests, 2);
    assert_eq!(calls.load(Relaxed), 2);
}

#[test]
fn hosted_attachment_and_resumed_job_require_consent_on_a_standalone_node() {
    let fixture = Fixture::new();
    let admission = fixture.start(TestPolicy::new(4), Hosting::Standalone);
    let (local_id, local) = fixture.attach(&admission, OPS);
    let hosted = fixture.browser(&admission);
    admission
        .update(|_, policy| {
            policy.hosted_handle = Some(hosted.id.clone());
            policy.consent = None;
        })
        .unwrap();
    let raw = input("serve/request", &budget(ACCOUNT, 0, 4, 100, 100, 20));
    let calls = AtomicUsize::new(0);
    let send = |caller, id| {
        admission.admit(
            caller,
            "serve/request",
            raw.as_bytes(),
            attempt(id, Effect::ExternalRequest),
        )
    };

    denied(send(hosted.caller(), 1), Code::PermissionDenied);
    let binding = JobBinding {
        id: [4; 32],
        net: Net::new(7, 42).unwrap(),
        grant: Some(GRANT),
        hosting: Hosting::Hosted,
    };
    denied(
        send(
            Caller::Job {
                invoking: INVOKER,
                handle: &local_id,
                binding,
            },
            1,
        ),
        Code::PermissionDenied,
    );
    instrument(send(bearer(&local), 1).unwrap(), &calls).unwrap();

    admission
        .update(|_, policy| policy.consent = Some(policy.limits.clone()))
        .unwrap();
    let permit = send(hosted.caller(), 2).unwrap();
    admission
        .update(|_, policy| policy.hosted_handle = None)
        .unwrap();
    denied(instrument(permit, &calls), Code::PermissionDenied);
    assert_eq!(calls.load(Relaxed), 1);
    assert_eq!(used(&admission).requests, 2);
}
fn assert_mutation_compacts_final_grant(close_other: bool) {
    let f = Fixture::new();
    let a = f.start(TestPolicy::new(4), Hosting::Standalone);
    let other = GrantId([33; 32]);
    let reversible = GrantId([34; 32]);
    if close_other {
        a.register_grant(other).unwrap();
    }
    let (_, h) = f.attach(&a, OPS);
    let body = input("serve/request", &budget(ACCOUNT, 0, 4, 100, 100, 30));
    let reserve = || {
        a.admit(
            bearer(&h),
            "serve/request",
            body.as_bytes(),
            attempt(1, Effect::ExternalRequest),
        )
        .unwrap()
        .execute(|_, _, _| Ok(()))
        .unwrap();
    };
    a.register_grant(reversible).unwrap();
    a.update(|_, p| p.grant = reversible).unwrap();
    reserve();
    a.update(|_, p| p.grant = GRANT).unwrap();
    reserve();
    for id in 35..40 {
        if a.lock().unwrap().journal.compaction_due() {
            break;
        }
        a.register_grant(GrantId([id; 32])).unwrap();
    }
    assert!(a.lock().unwrap().journal.compaction_due());
    a.update(|_, p| {
        p.height = 20;
        p.finalized = WorkHeight::new(20);
    })
    .unwrap();
    if close_other {
        a.close_grant(other).unwrap();
    } else {
        a.register_grant(other).unwrap();
    }
    assert!(!a.lock().unwrap().journal.compaction_due());
    let resident = a
        .lock()
        .unwrap()
        .journal
        .reservation(GRANT, AttemptId([1; 32]))
        .unwrap()
        .is_some();
    drop(a);
    let a = f.reopen(TestPolicy::new(4), Hosting::Standalone);
    let reopened = a
        .lock()
        .unwrap()
        .journal
        .reservation(GRANT, AttemptId([1; 32]))
        .unwrap()
        .is_some();
    assert_eq!(used(&a).requests, 1);
    {
        let state = a.lock().unwrap();
        assert_eq!(state.journal.usage(reversible).unwrap().requests, 1);
        assert!(
            state
                .journal
                .reservation(reversible, AttemptId([1; 32]))
                .unwrap()
                .is_some()
        );
    }
    let (_, h) = f.attach(&a, OPS);
    let fresh = a
        .admit(
            bearer(&h),
            "serve/request",
            body.as_bytes(),
            attempt(2, Effect::ExternalRequest),
        )
        .err();
    assert_eq!(
        (resident, reopened, fresh),
        (false, false, Some(Code::PermissionDenied))
    );
}

#[test]
fn registration_compacts_final_grant() {
    assert_mutation_compacts_final_grant(false);
}

#[test]
fn admission_reopens_while_child_waits_to_exec() {
    use crate::local::roots::with_child_before_exec;

    for _ in 0..200 {
        let fixture = Fixture::new();
        let admission = fixture.start(TestPolicy::new(4), Hosting::Standalone);
        with_child_before_exec(|| {
            let start_auth = || {
                Auth::start(
                    &fixture.data,
                    fixture.config.clone(),
                    Net::new(7, 42).unwrap(),
                )
            };
            assert!(matches!(start_auth(), Err(Code::Busy)));
            assert!(matches!(
                Journal::open(&fixture.data),
                Err(crate::local::journal::Error::Busy)
            ));

            drop(admission);
            // Check the two locks independently before restarting admission.
            drop(Journal::open(&fixture.data).expect("reopen journal before child exec"));
            let _reopened = fixture.start(TestPolicy::new(4), Hosting::Standalone);
        });
    }
    println!("200 admission restarts succeeded while a child waited before exec");
}

#[test]
fn closure_compacts_final_grant() {
    assert_mutation_compacts_final_grant(true);
}

#[test]
fn handle_expiring_during_final_checks_cannot_start() {
    struct ClockPolicy {
        base: TestPolicy,
        time: Arc<AtomicU64>,
        advance: bool,
        advance_in_compaction: bool,
    }
    impl Policy for ClockPolicy {
        type Intent = u64;
        type HumanReview = Review;
        fn height(&self) -> Result<WorkHeight> {
            if self.advance {
                self.time.store(2_000, Relaxed);
            }
            self.base.height()
        }
        fn service(&self, check: &Check<'_, Review, u64>) -> Result<Authorized<u64, Service>> {
            self.base.service(check)
        }
        fn closed_profiles(&self) -> bool {
            self.base.closed_profiles()
        }
        fn grant_ended(&self, grant: GrantId, _: &Budget) -> bool {
            if self.advance_in_compaction && grant != GRANT {
                self.time.store(2_000, Relaxed);
            }
            false
        }
    }
    let f = Fixture::new();
    let a = f.start(
        ClockPolicy {
            base: TestPolicy::new(4),
            time: Arc::clone(&f.time),
            advance: false,
            advance_in_compaction: false,
        },
        Hosting::Standalone,
    );
    let (_, h) = f.attach(&a, OPS);
    let body = input("serve/request", &budget(ACCOUNT, 0, 4, 100, 100, 30));
    let reserve = |id| {
        a.admit(
            bearer(&h),
            "serve/request",
            body.as_bytes(),
            attempt(id, Effect::ExternalRequest),
        )
    };
    let commit = reserve(1).unwrap();
    let prepare = reserve(2).unwrap();
    a.update(|_, p| p.advance = true).unwrap();
    f.time.store(1_999, Relaxed);
    denied(
        commit.execute::<()>(|_, _, _| panic!("effect started")),
        Code::Unauthenticated,
    );
    f.time.store(1_999, Relaxed);
    denied(
        prepare.prepare::<()>(|_| panic!("preparation started")),
        Code::Unauthenticated,
    );
    f.time.store(1_999, Relaxed);
    denied(reserve(3), Code::Unauthenticated);
    a.register_grant(GrantId([22; 32])).unwrap();
    assert!(a.lock().unwrap().journal.compaction_due());
    a.update(|_, p| {
        p.advance = false;
        p.advance_in_compaction = true;
    })
    .unwrap();
    f.time.store(1_999, Relaxed);
    denied(reserve(4), Code::Unauthenticated);
    assert_eq!(used(&a).requests, 2);
}

#[test]
fn policy_publication_orders_with_effect_start() {
    use std::{sync::mpsc, time::Duration};

    struct WaitingPolicy {
        base: TestPolicy,
        gate: Arc<Barrier>,
        wait: bool,
    }
    impl Policy for WaitingPolicy {
        type Intent = u64;
        type HumanReview = Review;

        fn height(&self) -> Result<WorkHeight> {
            self.base.height()
        }

        fn closed_profiles(&self) -> bool {
            self.base.closed_profiles()
        }

        fn service(&self, check: &Check<'_, Review, u64>) -> Result<Authorized<u64, Service>> {
            if self.wait {
                self.gate.wait();
                self.gate.wait();
            }
            self.base.service(check)
        }
    }

    let f = Fixture::new();
    let gate = Arc::new(Barrier::new(2));
    let a = f.start(
        WaitingPolicy {
            base: TestPolicy::new(3),
            gate: gate.clone(),
            wait: false,
        },
        Hosting::Standalone,
    );
    let (_, h) = f.attach(&a, OPS);
    let body = input("serve/request", &budget(ACCOUNT, 0, 3, 100, 100, 20));
    let reserve = |id| {
        a.admit(
            bearer(&h),
            "serve/request",
            body.as_bytes(),
            attempt(id, Effect::ExternalRequest),
        )
    };
    let first = reserve(1).unwrap();
    let second = reserve(2).unwrap();
    let withdrawn = br#"{"version":1,"grants":[]}"#;
    a.update(|_, p| p.wait = true).unwrap();
    thread::scope(|s| {
        let effect = s.spawn(|| {
            first.execute(|_, _, _| {
                assert_ne!(
                    private::read(&f.config, POLICY_FILE, 4096).unwrap(),
                    withdrawn
                );
                Ok(())
            })
        });
        gate.wait();
        let (attempting, ready) = mpsc::channel();
        let (completed, result) = mpsc::channel();
        let owner = &a;
        let publisher = s.spawn(move || {
            attempting.send(()).unwrap();
            completed
                .send(owner.replace_grant_policy(withdrawn))
                .unwrap();
        });
        ready.recv().unwrap();
        let early = result.recv_timeout(Duration::from_millis(100));
        gate.wait();
        assert_eq!(early, Err(mpsc::RecvTimeoutError::Timeout));
        effect.join().unwrap().unwrap();
        result.recv().unwrap().unwrap();
        publisher.join().unwrap();
    });
    denied(
        second.execute::<()>(|_, _, _| panic!("withdrawn effect started")),
        Code::PermissionDenied,
    );
    denied(reserve(3), Code::PermissionDenied);
    assert_eq!(used(&a).requests, 2);
}

pub(in crate::local) fn start_node_stop(start: crate::local::registry::Start<'_>) -> Result<Value> {
    let (policy, plan, input) = start.into_parts::<TestPolicy>()?;
    assert!(input.as_object().unwrap().is_empty());
    policy.local_starts += 1;
    if let Some(error) = policy.stop_error {
        return Err(error);
    }
    policy.transport.start(*plan);
    Ok(Value::Object(
        [("accepted".into(), Value::Bool(true))].into(),
    ))
}

#[test]
fn dispatcher_starts_registered_owner_once_per_admitted_attempt() {
    let f = Fixture::new();
    let mut policy = TestPolicy::new(3);
    policy.read_available = false;
    let a = f.start(policy, Hosting::Standalone);
    let (_, h) = f.attach(&a, OPS);
    let (_, reader) = f.attach(&a, r#"["node/logs"]"#);
    let dispatch = |secret, body: &[u8], id| {
        a.dispatch(
            bearer(secret),
            "node/stop",
            body,
            attempt(id, Effect::Local),
        )
    };
    denied(dispatch(&reader, b"{}", 1), Code::PermissionDenied);
    denied(
        dispatch(&h, br#"{"unknown":true}"#, 1),
        Code::InvalidArgument,
    );
    denied(
        a.dispatch(bearer(&reader), "node/logs", b"{}", Attempt::Read),
        Code::MissingData,
    );
    assert_eq!(a.lock().unwrap().policy.local_starts, 0);
    assert_eq!(used(&a).requests, 0);

    let reply = dispatch(&h, b"{}", 1).unwrap();
    let codec = OperationCodec::new("node/stop").unwrap();
    let bytes = codec.encode_result(&reply).unwrap();
    assert_eq!(bytes, br#"{"ok":true,"data":{"accepted":true}}"#);
    assert_eq!(
        codec.decode_response(&bytes).unwrap().get("data"),
        Some(&reply)
    );
    denied(dispatch(&h, b"{}", 1), Code::PermissionDenied);
    assert_eq!(used(&a).requests, 1);
    a.update(|_, policy| {
        assert_eq!(policy.local_starts, 1);
        assert_eq!(policy.transport.packets, [1]);
        policy.transport.retransmit();
        assert_eq!(policy.transport.packets, [1, 1]);
        policy.anchor = 2;
    })
    .unwrap();
    assert_eq!(used(&a).requests, 1);
    dispatch(&h, b"{}", 2).unwrap();
    a.update(|_, policy| policy.transport.retransmit()).unwrap();
    assert_eq!(used(&a).requests, 2);
    let state = a.lock().unwrap();
    assert_eq!(state.policy.local_starts, 2);
    assert_eq!(state.policy.transport.packets, [1, 1, 2, 2]);
}
#[test]
fn reduced_asset_ceiling_blocks_the_grant_until_restored() {
    let f = Fixture::new();
    let mut policy = TestPolicy::new(10);
    policy.debit = caps(0, 0, 0, 5, 0).amounts;
    let a = f.start(policy, Hosting::Hosted);
    let browser = f.browser(&a);
    let body = input("serve/request", &budget(ACCOUNT, 0, 10, 90, 90, 21));
    let next = |id| {
        a.admit(
            browser.caller(),
            "serve/request",
            body.as_bytes(),
            attempt(id, Effect::ExternalRequest),
        )
    };
    next(1).unwrap().execute(|_, _, _| Ok(())).unwrap();
    a.update(|_, p| p.debit = caps(0, 0, 0, 0, 1).amounts)
        .unwrap();
    let p = next(2).unwrap();
    a.update(|_, p| p.consent = Some(caps(10, 100, 100, 4, 100)))
        .unwrap();
    let at_commit = p.execute(|_, _, _| Ok(()));
    let at_admit = next(3).err();
    assert_eq!(
        (at_commit, at_admit),
        (Err(Code::LimitExceeded), Some(Code::LimitExceeded))
    );
    assert_eq!(used(&a), caps(2, 0, 0, 5, 1));
    a.update(|_, p| p.consent = Some(caps(10, 100, 100, 5, 100)))
        .unwrap();
    next(3).unwrap().execute(|_, _, _| Ok(())).unwrap();
    assert_eq!(used(&a), caps(3, 0, 0, 5, 2));
}
#[test]
fn failed_work_remains_charged_and_duplicate_ids_stay_consumed_after_restart() {
    let f = Fixture::new();
    let body = input("serve/request", &budget(ACCOUNT, 0, 9, 90, 90, 21));
    let policy = || {
        let mut p = TestPolicy::new(9);
        p.debit = caps(0, 1, 2, 3, 4).amounts;
        p
    };
    let a = f.start(policy(), Hosting::Hosted);
    let browser = f.browser(&a);
    let run = |id| {
        a.admit(
            browser.caller(),
            "serve/request",
            body.as_bytes(),
            attempt(id, Effect::ExternalRequest),
        )
    };
    denied(
        run(1).unwrap().prepare::<()>(|_| Err(Code::Unavailable)),
        Code::Unavailable,
    );
    denied(
        run(2).unwrap().execute::<()>(|_, _, _| {
            assert!(matches!(
                a.state.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            ));
            Err(Code::Unavailable)
        }),
        Code::Unavailable,
    );
    drop(run(3).unwrap());
    assert_eq!(used(&a), caps(3, 3, 6, 9, 12));
    a.compact().unwrap();
    drop(a);
    let a = f.reopen(policy(), Hosting::Hosted);
    let browser = f.browser(&a);
    for id in 1..=3 {
        denied(
            a.admit(
                browser.caller(),
                "serve/request",
                body.as_bytes(),
                attempt(id, Effect::ExternalRequest),
            ),
            Code::PermissionDenied,
        );
    }
    let page = format!(r#"{{"job_id":"{}"}}"#, hex([4; 32]));
    for (row, data) in [
        ("jobs/status", page.as_str()),
        ("jobs/page", page.as_str()),
        ("node/status", "{}"),
    ] {
        a.admit(browser.caller(), row, data.as_bytes(), Attempt::Read)
            .unwrap()
            .execute(|_, _, _| Ok(()))
            .unwrap();
    }
    assert_eq!(used(&a), caps(3, 3, 6, 9, 12));
    let p = a
        .admit(
            browser.caller(),
            "serve/request",
            body.as_bytes(),
            attempt(4, Effect::ExternalRequest),
        )
        .unwrap();
    p.execute(|_, _, _| Ok(())).unwrap();
    assert_eq!(used(&a), caps(4, 4, 8, 12, 16));
}

#[test]
fn authority_and_each_reduced_amount_are_rechecked_before_start() {
    let f = Fixture::new();
    let mut policy = TestPolicy::new(10);
    policy.debit = caps(0, 1, 2, 3, 4).amounts;
    let a = f.start(policy, Hosting::Hosted);
    let browser = f.browser(&a);
    let body = input("serve/request", &budget(ACCOUNT, 0, 10, 90, 90, 21));
    let calls = AtomicUsize::new(0);
    for (i, c) in [
        caps(10, 0, 100, 100, 100),
        caps(10, 100, 1, 100, 100),
        caps(10, 100, 100, 2, 100),
        caps(10, 100, 100, 100, 3),
    ]
    .into_iter()
    .enumerate()
    {
        a.update(|_, p| p.consent = Some(p.limits.clone())).unwrap();
        let permit = a
            .admit(
                browser.caller(),
                "serve/request",
                body.as_bytes(),
                attempt(i as u8, Effect::ExternalRequest),
            )
            .unwrap();
        a.update(|_, p| p.consent = Some(c)).unwrap();
        denied(instrument(permit, &calls), Code::LimitExceeded);
    }
    a.update(|_, p| {
        p.consent = Some(p.limits.clone());
        p.debit = Debit::default();
    })
    .unwrap();
    let body = input("work/reveal", &budget(ACCOUNT, 0, 10, 90, 90, 21));
    let p = a
        .admit(
            browser.caller(),
            "work/reveal",
            body.as_bytes(),
            attempt(5, Effect::Filing),
        )
        .unwrap();
    a.update(|_, p| p.work_only = false).unwrap();
    denied(instrument(p, &calls), Code::PermissionDenied);
    let body = input("wallet/send", &budget(ACCOUNT, 0, 10, 90, 90, 21));
    let p = a
        .admit(
            browser.caller(),
            "wallet/send",
            body.as_bytes(),
            attempt(6, Effect::Signature),
        )
        .unwrap();
    a.update(|_, p| p.session = None).unwrap();
    denied(instrument(p, &calls), Code::HumanActionRequired);
    assert_eq!(calls.load(Relaxed), 0);
    assert_eq!(used(&a), caps(6, 4, 8, 12, 16));
}

#[test]
fn policy_change_before_preparation_preserves_the_reservation() {
    let f = Fixture::new();
    let a = f.start(TestPolicy::new(4), Hosting::Hosted);
    let browser = f.browser(&a);
    let body = input("serve/request", &budget(ACCOUNT, 0, 4, 100, 100, 20));
    let permit = a
        .admit(
            browser.caller(),
            "serve/request",
            body.as_bytes(),
            attempt(1, Effect::ExternalRequest),
        )
        .unwrap();
    a.update(|_, p| p.consent = None).unwrap();
    denied(
        permit.prepare::<()>(|_| panic!("preparation started after consent withdrawal")),
        Code::PermissionDenied,
    );
    assert_eq!(used(&a).requests, 1);
}

#[test]
fn requires_the_exact_persisted_reservation() {
    let f = Fixture::new();
    let a = f.start(TestPolicy::new(4), Hosting::Standalone);
    let (_, h) = f.attach(&a, OPS);
    let body = input("serve/request", &budget(ACCOUNT, 0, 4, 100, 100, 20));
    let reserve = |description| a.admit(bearer(&h), "serve/request", body.as_bytes(), description);
    let mut permit = reserve(attempt(1, Effect::ExternalRequest)).unwrap();
    drop(
        reserve(Attempt::Work {
            id: AttemptId([2; 32]),
            effect: EffectId([8; 32]),
            kind: Effect::ExternalRequest,
        })
        .unwrap(),
    );
    permit.charged.as_mut().unwrap().id = AttemptId([2; 32]);
    denied(
        permit.execute::<()>(|_, _, _| panic!("wrong reservation started")),
        Code::PermissionDenied,
    );
    assert_eq!(used(&a).requests, 2);
}

#[test]
fn hosted_fees_and_local_requests_each_limit_admission() {
    let f = Fixture::new();
    let mut policy = TestPolicy::new(1);
    policy.debit.fees = BaseAmount::new(1);
    policy.consent = Some(caps(10, 0, 100, 100, 100));
    let a = f.start(policy, Hosting::Hosted);
    let browser = f.browser(&a);
    let body = input("serve/request", &budget(ACCOUNT, 0, 5, 100, 100, 20));
    let run = |id| {
        a.admit(
            browser.caller(),
            "serve/request",
            body.as_bytes(),
            attempt(id, Effect::ExternalRequest),
        )
    };
    denied(run(1), Code::LimitExceeded);
    assert_eq!(used(&a), Budget::default());
    a.update(|_, p| p.consent = Some(caps(10, 1, 100, 100, 100)))
        .unwrap();
    run(1).unwrap().execute(|_, _, _| Ok(())).unwrap();
    a.update(|_, p| p.consent = Some(caps(10, 10, 100, 100, 100)))
        .unwrap();
    denied(run(2), Code::LimitExceeded);
    assert_eq!(used(&a), caps(1, 1, 0, 0, 0));
}

// Keep this independent of runtime assertions. A borrowing execute receiver
// could otherwise satisfy all the accounting tests and allow a second start.
#[test]
fn execute_takes_the_permit_by_value() {
    type Start = fn(&mut TestPolicy, &u64, Value) -> Result<()>;
    type Execute = fn(EffectPermit<'static, TestPolicy>, Start) -> Result<()>;
    let _: Execute = EffectPermit::execute::<()>;
}

#[test]
fn closing_a_grant_retired_by_the_same_compaction_is_idempotent() {
    let f = Fixture::new();
    let a = f.start(TestPolicy::new(4), Hosting::Standalone);
    let (_, h) = f.attach(&a, OPS);
    let body = input("serve/request", &budget(ACCOUNT, 0, 4, 100, 100, 30));
    drop(
        a.admit(
            bearer(&h),
            "serve/request",
            body.as_bytes(),
            attempt(1, Effect::ExternalRequest),
        )
        .unwrap(),
    );
    assert!(a.lock().unwrap().journal.compaction_due());
    a.update(|_, p| p.finalized = WorkHeight::new(20)).unwrap();
    a.close_grant(GRANT).unwrap();
    a.close_grant(GRANT).unwrap();
    drop(a);
    let a = f.reopen(TestPolicy::new(4), Hosting::Standalone);
    assert_eq!(used(&a).requests, 1);
    assert!(
        a.lock()
            .unwrap()
            .journal
            .reservation(GRANT, AttemptId([1; 32]))
            .unwrap()
            .is_none()
    );
}

#[test]
fn explicit_human_review_authorizes_scoped_signing_without_automatic_fallback() {
    let f = Fixture::new();
    let mut policy = TestPolicy::new(4);
    policy.session = None;
    let a = f.start(policy, Hosting::Standalone);
    let (_, h) = f.attach(&a, OPS);
    let body = input("wallet/send", &budget(ACCOUNT, 0, 4, 100, 100, 20));
    let authorize = |caller| {
        a.admit(
            caller,
            "wallet/send",
            body.as_bytes(),
            attempt(1, Effect::Signature),
        )
    };
    denied(authorize(bearer(&h)), Code::HumanActionRequired);
    let review = Review {
        operation: "wallet/send",
        anchor: 2,
    };
    denied(authorize(Caller::Human(&review)), Code::HumanActionRequired);
    assert_eq!(used(&a).requests, 0);
    let review = Review {
        anchor: 1,
        ..review
    };
    authorize(Caller::Human(&review))
        .unwrap()
        .execute(|_, plan, _| {
            assert_eq!(*plan, 1);
            Ok(())
        })
        .unwrap();
    assert_eq!(used(&a).requests, 1);
}

#[test]
fn changed_submission_parent_returns_stale_reference_before_send() {
    let fixture = Fixture::new();
    let admission = fixture.start(TestPolicy::new(4), Hosting::Standalone);
    let (_, secret) = fixture.attach(&admission, OPS);
    let calls = AtomicUsize::new(0);
    for (index, operation) in ["wallet/relay-signed", "wallet/send"]
        .into_iter()
        .enumerate()
    {
        let body = input(operation, &budget(ACCOUNT, 0, 4, 100, 100, 20));
        let admit = |attempt_id| {
            admission.admit(
                bearer(&secret),
                operation,
                body.as_bytes(),
                attempt(attempt_id, Effect::Filing),
            )
        };
        let (permit, ()) = admit(index as u8 + 1).unwrap().prepare(|_| Ok(())).unwrap();
        admission
            .update(|_, policy| policy.parent.block_id = [6; 32])
            .unwrap();
        assert_eq!(instrument(permit, &calls), Err(Code::StaleReference));
        denied(admit(index as u8 + 3), Code::StaleReference);
        admission
            .update(|_, policy| policy.parent.block_id = [5; 32])
            .unwrap();
    }
    assert_eq!(calls.load(Relaxed), 0);
    assert_eq!(used(&admission).requests, 2);
}

#[test]
fn read_permit_keeps_the_original_resolved_intent() {
    let fixture = Fixture::new();
    let admission = fixture.start(TestPolicy::new(1), Hosting::Standalone);
    let (_, secret) = fixture.attach(&admission, OPS);
    let permit = admission
        .admit(bearer(&secret), "node/status", b"{}", Attempt::Read)
        .unwrap();
    admission.update(|_, policy| policy.anchor = 2).unwrap();
    let (permit, original) = permit.prepare(|intent| Ok(*intent)).unwrap();
    assert_eq!(original, 1);
    let live = permit
        .execute(|policy, intent, _| Ok((policy.anchor, *intent)))
        .unwrap();
    assert_eq!(live, (2, 1));

    let permit = admission
        .admit(bearer(&secret), "node/status", b"{}", Attempt::Read)
        .unwrap();
    admission
        .update(|_, policy| policy.read_available = false)
        .unwrap();
    assert_eq!(
        permit.execute(|_, _, _| panic!("unavailable read reached execution")),
        Err::<(), _>(Code::MissingData)
    );
    assert_eq!(used(&admission).requests, 0);
}

#[test]
fn live_read_checks_receive_the_single_resolved_selection() {
    struct Owner {
        head: At,
        resolutions: AtomicUsize,
        rechecks: AtomicUsize,
    }

    impl Policy for Owner {
        type Intent = At;
        type HumanReview = Review;

        fn height(&self) -> Result<WorkHeight> {
            Ok(WorkHeight::new(self.head.height))
        }

        fn read(&self, check: &Check<'_, Review, At>) -> Result<At> {
            assert!(check.pinned.is_none());
            assert_eq!(
                branch::select(check.input.get("source").unwrap())?,
                nacre_order::node::Select::Head
            );
            self.resolutions.fetch_add(1, Relaxed);
            Ok(self.head)
        }

        fn read_live(&self, check: &Check<'_, Review, At>, intent: &At) -> Result<()> {
            assert_eq!(check.pinned, Some(intent));
            self.rechecks.fetch_add(1, Relaxed);
            Ok(())
        }
    }

    let operations = r#"["chain/blocks"]"#;
    let fixture = Fixture::with_operations(operations);
    let original = TestPolicy::new(1).parent;
    let admission = fixture.start(
        Owner {
            head: original,
            resolutions: AtomicUsize::new(0),
            rechecks: AtomicUsize::new(0),
        },
        Hosting::Standalone,
    );
    let (_, secret) = fixture.attach(&admission, operations);
    let permit = admission
        .admit(
            bearer(&secret),
            "chain/blocks",
            br#"{"source":{"head":true},"limit":1}"#,
            Attempt::Read,
        )
        .unwrap();
    admission
        .update(|_, owner| {
            owner.head.height += 1;
            owner.head.block_id = [9; 32];
        })
        .unwrap();
    let (permit, prepared) = permit.prepare(|intent| Ok(*intent)).unwrap();
    assert_eq!(prepared, original);
    permit
        .execute(|owner, intent, _| {
            assert_eq!(*intent, original);
            assert_ne!(*intent, owner.head);
            assert_eq!(owner.resolutions.load(Relaxed), 1);
            assert_eq!(owner.rechecks.load(Relaxed), 2);
            Ok(())
        })
        .unwrap();
}

mod hub;

#[test]
fn nested_action_uses_strictest_role() {
    use crate::local::{
        human_tx::safety::fixture_action,
        manifest::{SAFETY_COMMIT, SAFETY_OPEN},
    };
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    let scope = r#"["safety/commit","safety/open","wallet/actions"]"#;
    let fixture = Fixture::with_operations(scope);
    let admission = fixture.start(TestPolicy::new(3), Hosting::Standalone);
    let (_, secret) = fixture.attach(&admission, scope);
    let caller = || bearer(&secret);
    let send = input("wallet/send", &budget(ACCOUNT, 0, 3, 100, 100, 20));
    let send: serde_json::Value = serde_json::from_str(&send).unwrap();
    for tag in [SAFETY_COMMIT, SAFETY_OPEN] {
        let action = URL_SAFE_NO_PAD.encode(fixture_action(tag));
        let body = serde_json::json!({
            "submit": send["submit"], "actions": [&send["action"], &serde_json::Value::String(action)],
            "disclose": true,
        }).to_string();
        denied(
            admission.admit(
                caller(),
                "wallet/actions",
                body.as_bytes(),
                attempt(1, Effect::Signature),
            ),
            Code::HumanActionRequired,
        );
    }
    assert_eq!(
        admission
            .lock()
            .unwrap()
            .policy
            .session_checks
            .load(Relaxed),
        0
    );
    assert_eq!(used(&admission), Budget::default());
}

#[test]
fn review_does_not_send() {
    use crate::local::{human_tx::safety::fixture_action, manifest::SAFETY_OPEN};
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    let scope = r#"["safety/open"]"#;
    let fixture = Fixture::with_operations(scope);
    let admission = fixture.start(TestPolicy::new(3), Hosting::Standalone);
    let invoking = Invoker {
        client: Client::Mcp,
        ..INVOKER
    };
    let (_, secret) = fixture.attach_client(&admission, scope, invoking);
    let send: serde_json::Value =
        serde_json::from_str(&input("wallet/send", &budget(ACCOUNT, 0, 3, 100, 100, 20))).unwrap();
    let body = serde_json::json!({
        "submit": send["submit"], "action": URL_SAFE_NO_PAD.encode(fixture_action(SAFETY_OPEN)),
        "disclose": true,
    })
    .to_string();
    denied(
        admission.review_operation(
            Caller::Bearer {
                invoking,
                secret: &secret,
            },
            "safety/open",
            body.as_bytes(),
            attempt(1, Effect::Filing),
        ),
        Code::HumanActionRequired,
    );
    assert_eq!(
        admission
            .lock()
            .unwrap()
            .policy
            .session_checks
            .load(Relaxed),
        0
    );
    assert_eq!(used(&admission), Budget::default());
}

#[test]
fn console_payment_approval_allows_one_exact_attempt_and_does_not_survive_restart() {
    const SEND: &str = "wallet/send";
    let fixture = Fixture::new();
    let admission = fixture.start(TestPolicy::new(8), Hosting::Standalone);
    let invoking = Invoker {
        client: Client::Mcp,
        ..INVOKER
    };
    let (_, secret) = fixture.attach_client(&admission, OPS, invoking);
    let body = input(SEND, &budget(ACCOUNT, 0, 8, 100, 100, 20));
    let calls = AtomicUsize::new(0);
    let caller = || Caller::Bearer {
        invoking,
        secret: &secret,
    };
    let sign = |id| attempt(id, Effect::Signature);
    let approve = || {
        let review = admission
            .review_operation(caller(), SEND, body.as_bytes(), sign(1))
            .unwrap();
        let now = fixture.time.load(Relaxed);
        decision::issue(
            &fixture.config,
            review.binding().unwrap(),
            now + 100,
            || Ok(now),
        )
        .unwrap()
    };
    // Give each retry a fresh attempt ID so journal deduplication cannot
    // stand in for consuming the approval.
    let retry = |node: &Admission<TestPolicy>, handle: &str, reference: &str, raw: &str, id| {
        let caller = Caller::Decided {
            invoking,
            secret: handle,
            decision: reference,
        };
        node.admit(caller, SEND, raw.as_bytes(), sign(id))
            .and_then(|permit| instrument(permit, &calls))
    };
    denied(
        admission.admit(caller(), SEND, body.as_bytes(), sign(1)),
        Code::HumanActionRequired,
    );
    let changed = input(SEND, &budget(ACCOUNT, 0, 8, 100, 99, 20));
    let reference = approve();
    denied(
        retry(&admission, &secret, &reference, &changed, 2),
        Code::StaleReference,
    );
    denied(
        retry(&admission, &secret, &reference, &body, 3),
        Code::StaleReference,
    );
    let late = approve();
    fixture.time.store(1_100, Relaxed);
    denied(
        retry(&admission, &secret, &late, &body, 4),
        Code::StaleReference,
    );
    assert_eq!(calls.load(Relaxed), 0);
    assert_eq!(used(&admission), Budget::default());

    let once = approve();
    retry(&admission, &secret, &once, &body, 5).unwrap();
    denied(
        retry(&admission, &secret, &once, &body, 6),
        Code::StaleReference,
    );
    let pending = approve();
    assert_eq!(calls.load(Relaxed), 1);
    let spent = used(&admission);
    assert_eq!(spent.requests, 1);
    drop(admission);

    let restarted = fixture.reopen(TestPolicy::new(8), Hosting::Standalone);
    let (_, fresh) = fixture.attach_client(&restarted, OPS, invoking);
    denied(
        retry(&restarted, &fresh, &pending, &body, 7),
        Code::StaleReference,
    );
    assert_eq!(calls.load(Relaxed), 1);
    assert_eq!(used(&restarted), spent);
}
