//! Test-only daemon driver using the real local transport, auth and journal.

#[cfg(not(test))]
compile_error!("NT1 fixture daemon is test-only");

#[cfg(unix)]
#[path = "cancelled_edit.rs"]
mod cancelled_edit;
#[path = "clock.rs"]
mod clock;
#[cfg(unix)]
#[path = "exam_opening.rs"]
mod exam_opening;
#[path = "fixture.rs"]
pub(super) mod fixture;
#[path = "pause.rs"]
mod pause;
#[path = "daemon_process.rs"]
mod process;

use std::{
    cell::Cell,
    fs,
    io::{self, BufRead, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::Duration,
};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use nacre_crypto::Net;
use nacre_order::node::{At, Select};
use nacre_replay::Stage;
use serde_json::{Value as Json, json};

use super::{
    admit::{
        Admission, Attempt, Authorized, Caller, Check, Effect, EffectPermit, Hosting, Identity,
        Policy,
    },
    auth::{Client, Invoker, Peer},
    branch,
    codec::Value,
    connection::{LauncherIdentity, ListenError, Listeners},
    grants::POLICY_FILE,
    journal::{AttemptId, Budget, Debit, EffectId, GrantId, Journal},
    launcher::{Launcher, RootKind},
    manifest::schema::Code,
    private,
    roots::Root,
    spend::{Limits, journal_error},
    units::WorkHeight,
};
use clock::Clock;
use fixture::{History, TempTree, atomic_write, hash_text};
use process::{
    CHILD_MODE, CHILD_ROOT, ChildMode, DaemonProcess, EVENT_PREFIX, IO_WAIT, STARTUP_WAIT,
};

const GRANT: GrantId = GrantId([20; 32]);
const MCP_GRANT: GrantId = GrantId([21; 32]);
const CLOCK_START: u64 = 1_800_000_000_000;
const OP: &str = "serve/stop";
const DEVICE_NAME: &str = "nacre-nt1-fake-device";
const INVOKER: Invoker<'static> = Invoker {
    principal: "fixture-operator",
    client: Client::Cli,
};

const MCP_INVOKER: Invoker<'static> = Invoker {
    principal: "fixture-mcp",
    client: Client::Mcp,
};

const DASHBOARD_INVOKER: Invoker<'static> = Invoker {
    principal: "fixture-dashboard",
    client: Client::Dashboard,
};

struct Service {
    launcher: Launcher,
    admission: Arc<Admission<FixturePolicy>>,
    clock: Clock,
    at: At,
    data: PathBuf,
}

impl Service {
    fn open(root: &Path) -> Result<Self, Code> {
        let data = root.join("data");
        let history =
            History::reopen(&data.join("history")).map_err(|err| branch::read_code(&err))?;
        let at = history
            .read(Select::Head)
            .map_err(|err| branch::read_code(&err))?;
        let config = host_config(root);
        let config = Root::approve(config.to_str().ok_or(Code::InvalidArgument)?, None)
            .map_err(|_| Code::PermissionDenied)?;
        let launcher = Launcher::from_config(&config, &data).map_err(|_| Code::PermissionDenied)?;
        let db = launcher
            .root(RootKind::Data)
            .map_err(|_| Code::PermissionDenied)?;
        let net = Net::new(at.network, at.fork).map_err(|_| Code::Unverified)?;
        let mut auth = launcher.start_auth(net)?;
        let clock = Clock::new(CLOCK_START);
        let auth_clock = clock.clone();
        auth.set_test_clock(move || auth_clock.now());
        let admission = Admission::new(
            auth,
            Journal::open(db).map_err(journal_error)?,
            FixturePolicy {
                history,
                on_anchor: Mutex::new(None),
                device: Device::Ready,
                outbox: Outbox(data.join("outbox")),
            },
            Hosting::Standalone,
        );
        admission.register_grant(GRANT)?;
        admission.register_grant(MCP_GRANT)?;
        Ok(Self {
            launcher,
            admission: Arc::new(admission),
            clock,
            at,
            data,
        })
    }

    fn attach(&self, operations: &[&str]) -> Json {
        self.try_attach(operations).unwrap()
    }

    fn try_attach(&self, operations: &[&str]) -> Result<Json, Code> {
        let token = self.launcher.bootstrap_token()?;
        let body = attach_request(self.at, operations);
        let result = self.admission.update(|auth, _| {
            auth.dispatch(
                "/v1/auth/attach",
                body.as_bytes(),
                Peer::test_launcher(INVOKER),
                Some(&token),
            )
        })??;
        serde_json::from_slice(&result).map_err(|_| Code::Internal)
    }

    fn reserve(&self, bearer: &str, attempt: u8) -> Result<EffectPermit<'_, FixturePolicy>, Code> {
        self.admission.admit(
            Caller::Bearer {
                invoking: INVOKER,
                secret: bearer,
            },
            OP,
            b"{}",
            Attempt::Work {
                id: AttemptId([attempt; 32]),
                effect: EffectId([1; 32]),
                kind: Effect::Local,
            },
        )
    }

    fn start(&self, bearer: &str, attempt: u8) -> Result<Value, Code> {
        self.reserve(bearer, attempt)?
            .execute(|policy, intent, _| policy.stop(intent))
    }

    #[cfg(unix)]
    async fn bind(&self) -> Result<Listeners, ListenError> {
        let root = self.launcher.root(RootKind::Data).unwrap();
        Listeners::bind(0, root, &self.data, &self.data).await
    }

    /// Windows publishes the pipe rendezvous under the data root.
    #[cfg(windows)]
    async fn bind(&self) -> Result<Listeners, ListenError> {
        Listeners::bind(0, self.launcher.root(RootKind::Data).unwrap())
    }
}

fn prepare() -> TempTree {
    let tree = TempTree::new();
    prepare_root(&tree.0);
    tree
}

fn prepare_root(root: &Path) -> At {
    let data = root.join("data");
    let host = host_config(root);
    create_private_dirs(root);
    let history = History::create(&data.join("history")).unwrap();
    history.install(Stage::MainOne, 18).unwrap();
    let at = history.publish(Stage::MainOne, 18).unwrap();
    let config = Root::test_approved(&host);
    set_grants(&config, at, &[OP], &[OP]);
    let approvals = json!({"version":1,"data":data});
    private::replace(&config, "approvals.json", approvals.to_string().as_bytes()).unwrap();
    at
}

#[cfg(unix)]
fn create_private_dirs(root: &Path) {
    let data = root.join("data");
    for path in [
        &data,
        &root.join("account"),
        &host_config(root),
        &data.join("outbox"),
    ] {
        fs::create_dir(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

/// Use the product's protected-DACL children, which its private checks need.
#[cfg(windows)]
fn create_private_dirs(root: &Path) {
    let tree = Root::open_native(root).unwrap();
    let data = tree.private_child("data", true).unwrap();
    data.private_child("outbox", true).unwrap();
    let account = tree.private_child("account", true).unwrap();
    account.private_child(".nacre", true).unwrap();
}

fn set_grants(config: &Root, at: At, cli: &[&str], mcp: &[&str]) {
    let grants: Vec<_> = [(INVOKER, cli), (MCP_INVOKER, mcp)]
        .into_iter()
        .filter(|(_, operations)| !operations.is_empty())
        .map(|(invoker, operations)| {
            json!({
                "principal": invoker.principal, "client": invoker.client.as_str(),
                "network": at.network, "fork": at.fork, "operations": operations,
            })
        })
        .collect();
    let policy = json!({"version":1,"grants":grants});
    private::replace(config, POLICY_FILE, policy.to_string().as_bytes()).unwrap();
}

fn host_config(root: &Path) -> PathBuf {
    root.join("account").join(".nacre")
}

fn bearer(attachment: &Json) -> &str {
    attachment["data"]["handle"]
        .as_str()
        .expect("scoped fixture handle")
}

fn attach_request(at: At, operations: &[&str]) -> String {
    attach_request_for(at, INVOKER, operations)
}

fn attach_request_for(at: At, invoker: Invoker<'_>, operations: &[&str]) -> String {
    json!({
        "principal": invoker.principal, "client": invoker.client.as_str(),
        "network": at.network, "fork": at.fork, "operations": operations, "seconds": 1,
    })
    .to_string()
}

#[cfg(unix)]
fn public_error(code: Code) -> Json {
    let (message, hint) = crate::failure::interface_error_text(code);
    json!({"ok":false,"error":{"code":code.as_str(),"message":message,"hint":hint,"deadline":null}})
}

struct Outbox(PathBuf);

impl Outbox {
    fn capture(&self, effect: EffectId, packet: &Json) -> Result<(), Code> {
        let path = self.0.join(hash_text(effect.0));
        let bytes = packet.to_string();
        match fs::read(&path) {
            Ok(existing) if existing == bytes.as_bytes() => Ok(()),
            Ok(_) => Err(Code::StaleReference),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                atomic_write(&path, bytes.as_bytes()).map_err(|_| Code::Internal)
            }
            Err(_) => Err(Code::Internal),
        }
    }
}

enum Device {
    Ready,
    Unavailable,
}

struct FixturePolicy {
    history: History,
    on_anchor: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    device: Device,
    outbox: Outbox,
}

#[derive(Eq, PartialEq)]
struct Stop {
    anchor: At,
    effect: EffectId,
}

impl FixturePolicy {
    fn head(&self) -> Result<At, Code> {
        self.history
            .read(Select::Head)
            .map_err(|err| branch::read_code(&err))
    }

    fn stop(&mut self, plan: &Stop) -> Result<Value, Code> {
        if matches!(self.device, Device::Unavailable) {
            return Err(Code::Unavailable);
        }
        let at = plan.anchor;
        self.outbox.capture(
            plan.effect,
            &json!({
                "device": DEVICE_NAME, "operation": OP, "network": at.network, "fork": at.fork,
                "height": at.height, "block": hash_text(at.block_id),
            }),
        )?;
        Ok(Value::Object(
            [("accepted".into(), Value::Bool(true))].into(),
        ))
    }
}

impl Policy for FixturePolicy {
    type Intent = Stop;
    type HumanReview = ();

    fn lock_fixture_history(&self) -> Result<Option<fs::File>, Code> {
        self.history
            .lock_for_admission()
            .map(Some)
            .map_err(|error| match error.kind() {
                io::ErrorKind::NotFound => {
                    branch::read_code(&nacre_order::node::Failure::Io(error))
                }
                _ => Code::Internal,
            })
    }

    fn height(&self) -> Result<WorkHeight, Code> {
        Ok(WorkHeight::new(self.head()?.height))
    }

    /// A person reviews a decision against the checked head.
    fn approval_point(&self) -> Result<At, Code> {
        self.head()
    }

    fn anchor(&self, _: &Check<'_, (), Stop>, _: &Stop) -> Result<Option<At>, Code> {
        if let Some(hook) = self.on_anchor.lock().unwrap().take() {
            hook();
        }
        self.head().map(Some)
    }

    fn local(&self, check: &Check<'_, (), Stop>) -> Result<Authorized<Stop, ()>, Code> {
        let Attempt::Work {
            kind: Effect::Local,
            effect,
            ..
        } = check.attempt
        else {
            return Err(Code::PermissionDenied);
        };
        if check.operation != OP {
            return Err(Code::PermissionDenied);
        }
        let Identity::Scoped { invoking, .. } = check.identity else {
            return Err(Code::PermissionDenied);
        };
        let grant = match invoking.client {
            Client::Cli => GRANT,
            Client::Mcp => MCP_GRANT,
            _ => return Err(Code::PermissionDenied),
        };
        Ok(Authorized {
            intent: Stop {
                anchor: self.head()?,
                effect,
            },
            authority: (),
            limits: Limits {
                grant,
                caps: Budget {
                    requests: 2,
                    amounts: Debit::default(),
                },
                expiry: None,
            },
            debit: Debit::default(),
        })
    }
}

/// The test owner of `serve/stop` starts the captured device stop.
pub(super) fn start_fixture_stop(start: super::registry::Start<'_>) -> Result<Value, Code> {
    let (policy, plan, _) = start.into_parts::<FixturePolicy>()?;
    policy.stop(plan)
}

pub(super) fn event(message: impl std::fmt::Display) {
    let mut out = io::stdout().lock();
    writeln!(out, "\n{EVENT_PREFIX}{message}").unwrap();
    out.flush().unwrap();
}

#[test]
#[ignore = "started by the NT1 fixture process launcher"]
fn fixture_child() {
    let Some(mode) = std::env::var_os(CHILD_MODE) else {
        return;
    };
    let root = PathBuf::from(std::env::var_os(CHILD_ROOT).expect("fixture root"));
    let mode = mode.to_str().unwrap();
    match mode {
        "prepare" => {
            let at = prepare_root(&root);
            event(json!({"network":at.network,"fork":at.fork}));
            return;
        }
        "build" => {
            let principals = [INVOKER.principal, MCP_INVOKER.principal];
            event(super::daemon::tests::check::stage(&root, &principals));
            return;
        }
        #[cfg(unix)]
        "exam-opening" => {
            exam_opening::run(&root);
            return;
        }
        #[cfg(unix)]
        "measured-backend" => {
            super::daemon::tests::compute::serve_measurements(&root);
            return;
        }
        #[cfg(unix)]
        "edit-outcomes" => {
            use super::obligations::{MeasuredOutcome, Obligations};

            let traces = fixture::traces();
            let at = At::from(traces.release_at(Stage::MainOne, 17).unwrap());
            let enrolled = At::from(traces.release_at(Stage::MainOne, 1).unwrap());
            let improvement = &traces.block(Stage::MainOne, 18).unwrap().summary["improvement"];
            let commit =
                nacre_replay::parse_hash(improvement["admitted"][0].as_str().unwrap()).unwrap();
            let path = root.join("data");
            let data = Root::approve_data(path.to_str().unwrap()).unwrap();
            Obligations::open(&data)
                .unwrap()
                .write_edit_outcome_fixture(
                    INVOKER.principal,
                    commit,
                    enrolled,
                    Some(MeasuredOutcome {
                        at,
                        gain: -3,
                        standard_error: Some(0),
                        wins: 1,
                        losses: 2,
                        ties: 0,
                        decision: None,
                    }),
                );
            event("measured");
            return;
        }
        #[cfg(unix)]
        "cancelled-edit" => {
            cancelled_edit::serve(&root, INVOKER.principal);
            return;
        }
        #[cfg(unix)]
        "tab-settlement" => {
            super::daemon::tests::tab_settlement::serve(&root, [INVOKER, MCP_INVOKER]);
            return;
        }
        #[cfg(unix)]
        "activation" => {
            super::daemon::tests::activation::serve(&root, [INVOKER, MCP_INVOKER]);
            return;
        }
        #[cfg(unix)]
        "service-offline" => {
            super::daemon::tests::service_offline::serve(&root, [INVOKER, MCP_INVOKER]);
            return;
        }
        #[cfg(unix)]
        "checker-choice" => {
            super::daemon::tests::checker_choice::serve(&root, [INVOKER, MCP_INVOKER]);
            return;
        }
        #[cfg(unix)]
        "signal-window" => {
            super::daemon::tests::signal_window::serve(&root);
            return;
        }
        "claim-edges" | "dashboard-reads" => {
            super::daemon::tests::claim_edges::serve(
                &root,
                [INVOKER, MCP_INVOKER],
                mode == "dashboard-reads",
            );
            return;
        }
        #[cfg(unix)]
        "prepared-plan" => {
            super::daemon::tests::prepared_plan::serve(&root);
            return;
        }
        #[cfg(unix)]
        "hub-limits" => {
            super::daemon::tests::hub_limits::serve(
                &root,
                [INVOKER, MCP_INVOKER, DASHBOARD_INVOKER],
            );
            return;
        }
        "publish-mining-status" => {
            let mut input = String::new();
            io::stdin().lock().read_line(&mut input).unwrap();
            let (payout, configured) = serde_json::from_str(&input).unwrap();
            let data = root.join("data");
            let data = Root::approve_data(data.to_str().unwrap()).unwrap();
            let mut publisher = super::host_state::publish::Publisher::open(&data).unwrap();
            publisher.configure(payout, Some(configured)).unwrap();
            drop(publisher);
            event("published");
            return;
        }
        #[cfg(windows)]
        "install" => {
            install_package(&root);
            event("installed");
            return;
        }
        "usage" => {
            let data = root.join("data");
            let data = Root::approve_data(data.to_str().unwrap()).unwrap();
            let journal = Journal::open(&data).unwrap();
            let usage = [GRANT, MCP_GRANT].map(|grant| {
                let budget = journal.usage(grant).unwrap();
                json!({"requests":budget.requests,"zero_debit":budget.amounts.is_zero()})
            });
            event(json!(usage));
            return;
        }
        _ => {}
    }
    let service = match Service::open(&root) {
        Ok(service) => service,
        Err(code) => {
            event(format_args!("startup-error {}", code.as_str()));
            return;
        }
    };
    match mode {
        "listen" => {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let listeners = match service.bind().await {
                        Ok(listeners) => listeners,
                        Err(err) if super::connection::bind_denied(&err) => {
                            event("bind-denied");
                            return;
                        }
                        Err(err) => panic!("bind NT1 fixture listeners: {err}"),
                    };
                    event(listeners.tcp_addr());
                    let invoker = Cell::new(INVOKER);
                    listeners
                        .serve(
                            Arc::clone(&service.admission),
                            |_| {
                                Some(LauncherIdentity {
                                    principal: invoker.get().principal.into(),
                                    client: invoker.get().client,
                                })
                            },
                            listen_commands(&service, &invoker),
                        )
                        .await
                        .unwrap();
                });
        }
        "reserved" | "effect" => {
            if let Err(code) = effect_checkpoint(&service, mode) {
                event(format_args!("startup-error {}", code.as_str()));
            }
        }
        _ => panic!("unknown NT1 child mode"),
    }
}

/// The transport startup test installs the same way: the CLI and a private
/// `sidecar` directory holding the verified Bare package.
#[cfg(windows)]
fn install_package(root: &Path) {
    use nacre_host::windows::files::Name;

    use super::daemon::tests::{copy_into, install_files};

    let input = |name| PathBuf::from(std::env::var_os(name).expect("install input"));
    let install = Root::open_native(root).unwrap();
    let cli = input(process::INSTALL_CLI);
    copy_into(&install, &Name::text("nacre.exe").unwrap(), &cli).unwrap();
    let runtime = install.private_child("sidecar", true).unwrap();
    install_files(&runtime, &input(process::INSTALL_PACKAGE)).unwrap();
}

fn effect_checkpoint(service: &Service, mode: &str) -> Result<(), Code> {
    let attachment = service.try_attach(&[OP])?;
    let token = attachment["data"]["handle"].as_str().ok_or_else(|| {
        attachment["error"]["code"]
            .as_str()
            .and_then(Code::parse)
            .unwrap_or(Code::Internal)
    })?;
    let permit = service.reserve(token, 1)?;
    if mode == "reserved" {
        pause::at(|| event("reserved"), io::stdin().lock())
            .expect("parent releases reservation checkpoint");
    }
    match permit.execute(|policy, intent, _| policy.stop(intent)) {
        Ok(_) => event("effect"),
        Err(code) => event(code.as_str()),
    }
    let _ = io::stdin().read(&mut [0]).unwrap();
    Ok(())
}

async fn listen_commands(service: &Service, invoker: &Cell<Invoker<'static>>) {
    use tokio::io::AsyncBufReadExt;

    let mut commands = tokio::io::BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = commands.next_line().await.unwrap() {
        let reply = match line.split_ascii_whitespace().collect::<Vec<_>>().as_slice() {
            ["identity", "cli"] => {
                invoker.set(INVOKER);
                "cli".to_owned()
            }
            ["identity", "mcp"] => {
                invoker.set(MCP_INVOKER);
                "mcp".to_owned()
            }
            ["identity", "dashboard"] => {
                invoker.set(DASHBOARD_INVOKER);
                "dashboard".to_owned()
            }
            ["advance", ms] => {
                service.clock.advance(ms.parse().unwrap());
                service.clock.now().to_string()
            }
            ["sync-clock"] => {
                let now = super::auth::unix_ms().unwrap();
                service.clock.set(now);
                now.to_string()
            }
            _ => panic!("unknown fixture pipe command"),
        };
        event(reply);
    }
}

fn outcome(result: Result<Value, Code>, code: Code) {
    assert_eq!(result.unwrap_err(), code);
}

fn outbox_file(service: &Service) -> PathBuf {
    service.data.join("outbox").join(hash_text([1; 32]))
}

fn launch(root: &Path, mode: ChildMode) -> DaemonProcess {
    DaemonProcess::launch(&std::env::current_exe().unwrap(), root, mode)
}

#[test]
fn service_rechecks_grant_expiry_and_branch_before_effect() {
    let tree = prepare();
    let service = Service::open(&tree.0).unwrap();
    let denied = service.attach(&["node/status"]);
    assert_eq!(denied["error"]["code"], "permission-denied");

    let attachment = service.attach(&[OP]);
    assert_eq!(
        attachment["data"]["expires_ms"],
        (CLOCK_START + 1_000).to_string()
    );
    let permit = service.reserve(bearer(&attachment), 1).unwrap();
    service.clock.advance(1_000);
    outcome(
        permit.execute(|policy, plan, _| policy.stop(plan)),
        Code::Unauthenticated,
    );
    assert!(!outbox_file(&service).exists());

    let attachment = service.attach(&[OP]);
    let permit = service.reserve(bearer(&attachment), 2).unwrap();
    assert_ne!(publish_retry(&tree.0), service.at);
    outcome(
        permit.execute(|policy, plan, _| policy.stop(plan)),
        Code::StaleReference,
    );
    assert_eq!(
        fs::read_dir(service.data.join("outbox")).unwrap().count(),
        0
    );
}

fn publish_retry(root: &Path) -> At {
    let dir = root.join("data/history");
    let controller = History::reopen(&dir).unwrap();
    controller.install(Stage::Retry, 18).unwrap();
    let replacement = controller.publish(Stage::Retry, 18).unwrap();
    assert_eq!(
        History::reopen(&dir).unwrap().read(Select::Head).unwrap(),
        replacement
    );
    replacement
}

#[test]
fn child_rechecks_published_branch_after_reservation() {
    let tree = prepare();
    let old = History::reopen(&tree.0.join("data/history"))
        .unwrap()
        .read(Select::Head)
        .unwrap();
    let mut child = launch(&tree.0, ChildMode::BeforeEffect);
    assert_eq!(child.event(), "reserved");
    assert_ne!(publish_retry(&tree.0), old);
    child.input.as_mut().unwrap().write_all(&[1]).unwrap();
    assert_eq!(child.event(), Code::StaleReference.as_str());
    assert_eq!(fs::read_dir(tree.0.join("data/outbox")).unwrap().count(), 0);
    child.stop();
}

#[test]
fn effect_holds_the_selection_lock_through_device_start() {
    let tree = prepare();
    let service = Service::open(&tree.0).unwrap();
    let attachment = service.attach(&[OP]);
    let permit = service.reserve(bearer(&attachment), 1).unwrap();
    let publisher = fs::File::open(service.data.join("history/selection.lock")).unwrap();
    permit
        .execute(|policy, plan, _| {
            assert!(matches!(
                publisher.try_lock(),
                Err(fs::TryLockError::WouldBlock)
            ));
            policy.stop(plan)
        })
        .unwrap();
    publisher.try_lock().unwrap();
    assert!(outbox_file(&service).is_file());
}

#[test]
fn missing_history_is_reported_by_fixture_child() {
    let tree = prepare();
    fs::remove_dir_all(tree.0.join("data/history")).unwrap();
    let child = launch(&tree.0, ChildMode::BeforeEffect);
    assert_eq!(child.event(), "startup-error missing-data");
    child.stop();
}

#[test]
fn unavailable_device_consumes_attempt_and_outbox_captures_only_the_retry() {
    let tree = prepare();
    let service = Service::open(&tree.0).unwrap();
    let attachment = service.attach(&[OP]);
    let token = bearer(&attachment);
    service
        .admission
        .update(|_, policy| policy.device = Device::Unavailable)
        .unwrap();
    outcome(service.start(token, 1), Code::Unavailable);
    assert!(!outbox_file(&service).exists());
    service
        .admission
        .update(|_, policy| policy.device = Device::Ready)
        .unwrap();
    outcome(service.start(token, 1), Code::PermissionDenied);
    service.start(token, 2).unwrap();
    outcome(service.start(token, 3), Code::LimitExceeded);
    let packet: Json = serde_json::from_slice(&fs::read(outbox_file(&service)).unwrap()).unwrap();
    assert_eq!(packet["block"], hash_text(service.at.block_id));
    assert_eq!(packet["device"], DEVICE_NAME);
    assert_eq!(packet["operation"], OP);
}

#[test]
fn killed_after_reservation_recovers_accounting_without_an_effect() {
    let tree = prepare();
    let child = launch(&tree.0, ChildMode::BeforeEffect);
    assert_eq!(child.event(), "reserved");
    child.kill();

    let data_path = tree.0.join("data");
    let data = Root::approve_data(data_path.to_str().unwrap()).unwrap();
    let journal = Journal::open(&data).unwrap();
    assert_eq!(journal.usage(GRANT).unwrap().requests, 1);
    let reservation = journal
        .reservation(GRANT, AttemptId([1; 32]))
        .unwrap()
        .unwrap();
    assert_eq!(reservation.effect, EffectId([1; 32]));
    drop(journal);

    let first = Service::open(&tree.0).unwrap();
    let first_attachment = first.attach(&[OP]);
    let old_handle = bearer(&first_attachment);
    outcome(first.start(old_handle, 1), Code::PermissionDenied);
    assert_eq!(fs::read_dir(first.data.join("outbox")).unwrap().count(), 0);
    drop(first);

    let service = Service::open(&tree.0).unwrap();
    outcome(service.start(old_handle, 2), Code::Unauthenticated);
    let attachment = service.attach(&[OP]);
    let token = bearer(&attachment);
    outcome(service.start(token, 1), Code::PermissionDenied);
    assert!(!outbox_file(&service).exists());
    service.start(token, 2).unwrap();
    outcome(service.start(token, 3), Code::LimitExceeded);
    assert!(outbox_file(&service).exists());
}

#[cfg(unix)]
#[test]
fn killed_after_effect_keeps_exactly_one_captured_packet() {
    let tree = prepare();
    let child = launch(&tree.0, ChildMode::AfterEffect);
    assert_eq!(child.event(), "effect");
    child.kill();

    let service = Service::open(&tree.0).unwrap();
    let file = outbox_file(&service);
    let original = fs::File::open(&file).unwrap();
    let packet = fs::read(&file).unwrap();
    let attachment = service.attach(&[OP]);
    let token = bearer(&attachment);
    outcome(service.start(token, 1), Code::PermissionDenied);
    service.start(token, 2).unwrap();
    outcome(service.start(token, 3), Code::LimitExceeded);
    let outbox = Outbox(service.data.join("outbox"));
    assert_eq!(
        outbox.capture(EffectId([1; 32]), &json!({"different":true})),
        Err(Code::StaleReference)
    );
    assert_eq!(
        original.metadata().unwrap().ino(),
        fs::metadata(&file).unwrap().ino()
    );
    assert_eq!(packet, fs::read(&file).unwrap());
    assert_eq!(fs::read_dir(file.parent().unwrap()).unwrap().count(), 1);
}

#[test]
fn fixtures_keep_independent_clocks_outboxes_and_cleanup() {
    let first_tree = prepare();
    let second_tree = prepare();
    let first = Service::open(&first_tree.0).unwrap();
    let second = Service::open(&second_tree.0).unwrap();
    let first_attachment = first.attach(&[OP]);
    let second_attachment = second.attach(&[OP]);
    first.clock.advance(1_000);
    assert_eq!(second.clock.now(), CLOCK_START);
    outcome(
        first.start(bearer(&first_attachment), 1),
        Code::Unauthenticated,
    );
    second.start(bearer(&second_attachment), 1).unwrap();
    assert_eq!(fs::read_dir(first.data.join("outbox")).unwrap().count(), 0);
    assert_eq!(fs::read_dir(second.data.join("outbox")).unwrap().count(), 1);

    let first_path = first_tree.0.clone();
    drop(first);
    drop(first_tree);
    assert!(!first_path.exists());
    assert!(outbox_file(&second).is_file());
    let second_path = second_tree.0.clone();
    drop(second);
    drop(second_tree);
    assert!(!second_path.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn fixture_service_dispatches_and_revokes_over_unix_socket_pairs() {
    use tokio::net::UnixStream;

    use super::{connection, manifest::schema::Code};

    async fn post(
        service: &Service,
        path: &str,
        token: &str,
        body: &[u8],
        invoker: Option<Invoker<'_>>,
    ) -> Json {
        let (client, server) = UnixStream::pair().unwrap();
        let peer = invoker.map(|invoker| Peer::from_unix_launcher(&server, invoker).unwrap());
        let (reply, ()) = tokio::join!(
            connection::exchange(client, path, token, body),
            connection::serve_one(&service.admission, server, "localhost", peer),
        );
        serde_json::from_slice(&reply.unwrap().body).unwrap()
    }

    let tree = prepare();
    let service = Service::open(&tree.0).unwrap();
    let bootstrap = service.launcher.bootstrap_token().unwrap();
    let request = attach_request(service.at, &[OP]);
    let attachment = post(
        &service,
        "/v1/auth/attach",
        &bootstrap,
        request.as_bytes(),
        Some(INVOKER),
    )
    .await;
    let cli = bearer(&attachment);
    let result = post(&service, "/v1/serve/stop", cli, b"{}", None).await;
    assert_eq!(result, json!({"ok":true,"data":{"accepted":true}}));
    let mcp_request = attach_request_for(service.at, MCP_INVOKER, &[OP]);
    let denied = post(
        &service,
        "/v1/auth/attach",
        &bootstrap,
        mcp_request.as_bytes(),
        Some(INVOKER),
    )
    .await;
    assert_eq!(denied, public_error(Code::PermissionDenied));
    let mcp_attachment = post(
        &service,
        "/v1/auth/attach",
        &bootstrap,
        mcp_request.as_bytes(),
        Some(MCP_INVOKER),
    )
    .await;
    let mcp = bearer(&mcp_attachment);
    assert!(mcp != cli);
    let revoke = json!({"id":attachment["data"]["id"]}).to_string();
    let result = post(&service, "/v1/auth/revoke", mcp, revoke.as_bytes(), None).await;
    assert_eq!(result, public_error(Code::PermissionDenied));
    let result = post(&service, "/v1/auth/revoke", cli, revoke.as_bytes(), None).await;
    assert_eq!(result, json!({"ok":true,"data":{"accepted":true}}));
    let result = post(&service, "/v1/serve/stop", cli, b"{}", None).await;
    assert_eq!(result, public_error(Code::Unauthenticated));
    // The MCP handle outlives the CLI's revocation. Its local state change
    // still needs the person's one-use decision (spec 16, Admission and
    // launch), and the refusal starts nothing.
    let result = post(&service, "/v1/serve/stop", mcp, b"{}", None).await;
    assert_eq!(result, public_error(Code::HumanActionRequired));
    assert_eq!(
        fs::read_dir(service.data.join("outbox")).unwrap().count(),
        1
    );
    let decision = connection::approve_once(
        &*service.admission,
        service.launcher.config(),
        &bootstrap,
        ("/v1/serve/stop", mcp, b"{}"),
        service.clock.now(),
    )
    .await
    .unwrap_or_else(|reply| panic!("{}", String::from_utf8_lossy(&reply.body)));
    for expected in [
        json!({"ok":true,"data":{"accepted":true}}),
        public_error(Code::StaleReference),
    ] {
        let reply = connection::exchange_decided(
            &*service.admission,
            ("/v1/serve/stop", mcp, b"{}"),
            &decision,
        )
        .await;
        assert_eq!(
            serde_json::from_slice::<Json>(&reply.body).unwrap(),
            expected
        );
    }
    assert_eq!(
        fs::read_dir(service.data.join("outbox")).unwrap().count(),
        2
    );
    drop(service);
    let data = Root::approve_data(tree.0.join("data").to_str().unwrap()).unwrap();
    let journal = Journal::open(&data).unwrap();
    for grant in [GRANT, MCP_GRANT] {
        assert_eq!(journal.usage(grant).unwrap().requests, 1);
        assert!(journal.usage(grant).unwrap().amounts.is_zero());
    }
}

#[test]
fn drop_history_between_reserve_and_effect() {
    let tree = prepare();
    let service = Service::open(&tree.0).unwrap();
    let handle = service.attach(&[OP]);
    let permit = service.reserve(bearer(&handle), 1).unwrap();
    fs::remove_dir_all(service.data.join("history")).unwrap();
    let code = permit.execute(|p, plan, _| p.stop(plan)).unwrap_err();
    assert_eq!(
        fs::read_dir(service.data.join("outbox")).unwrap().count(),
        0
    );
    assert_eq!(Service::open(&tree.0).err(), Some(Code::MissingData));
    assert_eq!(code, Code::MissingData);
}

#[test]
fn selection_file_missing_or_damaged() {
    let tree = prepare();
    let service = Service::open(&tree.0).unwrap();
    let handle = service.attach(&[OP]);
    let permit = service.reserve(bearer(&handle), 1).unwrap();
    let path = service.data.join("history/selected.json");
    let bytes = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    outcome(permit.execute(|p, plan, _| p.stop(plan)), Code::MissingData);
    fs::write(&path, bytes).unwrap();
    let permit = service.reserve(bearer(&handle), 2).unwrap();
    fs::write(&path, b"{}").unwrap();
    outcome(permit.execute(|p, plan, _| p.stop(plan)), Code::Unverified);
    assert_eq!(
        fs::read_dir(service.data.join("outbox")).unwrap().count(),
        0
    );
    drop(service);
    assert_eq!(Service::open(&tree.0).err(), Some(Code::Unverified));
}

#[test]
fn withdraw_after_prepare() {
    let tree = prepare();
    let service = Service::open(&tree.0).unwrap();
    let handle = service.attach(&[OP]);
    let permit = service.reserve(bearer(&handle), 1).unwrap();
    let (permit, ()) = permit.prepare(|_| Ok(())).unwrap();
    service
        .admission
        .replace_grant_policy(br#"{"version":1,"grants":[]}"#)
        .unwrap();
    outcome(
        permit.execute(|p, plan, _| p.stop(plan)),
        Code::PermissionDenied,
    );
    assert_eq!(
        fs::read_dir(service.data.join("outbox")).unwrap().count(),
        0
    );
    drop(service);
    let data = Root::approve_data(tree.0.join("data").to_str().unwrap()).unwrap();
    assert_eq!(
        Journal::open(&data).unwrap().usage(GRANT).unwrap().requests,
        1
    );
}

#[test]
fn child_withdraw_after_reservation() {
    let tree = prepare();
    let mut child = launch(&tree.0, ChildMode::BeforeEffect);
    assert_eq!(child.event(), "reserved");
    let config = Root::test_approved(&host_config(&tree.0));
    private::replace(&config, POLICY_FILE, br#"{"version":1,"grants":[]}"#).unwrap();
    child.input.as_mut().unwrap().write_all(&[1]).unwrap();
    assert_eq!(child.event(), Code::PermissionDenied.as_str());
    child.stop();
    assert_eq!(fs::read_dir(tree.0.join("data/outbox")).unwrap().count(), 0);
}

#[test]
fn child_startup_without_grant() {
    let tree = prepare();
    fs::remove_file(host_config(&tree.0).join(POLICY_FILE)).unwrap();
    let child = launch(&tree.0, ChildMode::BeforeEffect);
    let result = child.events.recv_timeout(STARTUP_WAIT);
    assert_eq!(fs::read_dir(tree.0.join("data/outbox")).unwrap().count(), 0);
    assert_eq!(result, Ok("startup-error permission-denied".to_owned()));
    child.stop();
}

#[test]
fn child_startup_reports_a_reused_reservation() {
    let tree = prepare();
    let service = Service::open(&tree.0).unwrap();
    let handle = service.attach(&[OP]);
    drop(service.reserve(bearer(&handle), 1).unwrap());
    drop(service);

    let child = launch(&tree.0, ChildMode::BeforeEffect);
    assert_eq!(child.event(), "startup-error permission-denied");
    child.stop();
    assert_eq!(fs::read_dir(tree.0.join("data/outbox")).unwrap().count(), 0);
}

#[derive(Clone, Copy, Debug)]
enum Checkpoint {
    Reserve,
    Prepare,
    Start,
}

#[test]
fn competing_publication_waits_for_each_admission_checkpoint() {
    for checkpoint in [Checkpoint::Reserve, Checkpoint::Prepare, Checkpoint::Start] {
        let tree = prepare();
        let service = Service::open(&tree.0).unwrap();
        let handle = service.attach(&[OP]);
        let token = bearer(&handle);
        let history = History::reopen(&service.data.join("history")).unwrap();
        history.install(Stage::Retry, 18).unwrap();

        let (start_tx, start_rx) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let publisher = thread::spawn(move || {
            start_rx.recv_timeout(IO_WAIT).unwrap();
            ready_tx.send(()).unwrap();
            done_tx
                .send(history.publish(Stage::Retry, 18).unwrap())
                .unwrap();
        });
        let competing_writer = move || {
            start_tx.send(()).unwrap();
            ready_rx.recv_timeout(IO_WAIT).unwrap();
            let during = done_rx.recv_timeout(Duration::from_millis(300));
            (done_rx, during)
        };
        let (wait_tx, wait_rx) = mpsc::channel();
        let hook = move || {
            wait_tx.send(competing_writer()).unwrap();
        };
        let set_hook = |hook: Box<dyn FnOnce() + Send>| {
            service
                .admission
                .update(|_, policy| {
                    *policy.on_anchor.lock().unwrap() = Some(hook);
                })
                .unwrap();
        };

        match checkpoint {
            Checkpoint::Reserve => {
                set_hook(Box::new(hook));
                drop(service.reserve(token, 1).unwrap());
            }
            Checkpoint::Prepare => {
                let permit = service.reserve(token, 1).unwrap();
                set_hook(Box::new(hook));
                let (permit, ()) = permit.prepare(|_| Ok(())).unwrap();
                drop(permit);
            }
            Checkpoint::Start => {
                let permit = service.reserve(token, 1).unwrap();
                permit
                    .execute(|policy, plan, _| {
                        hook();
                        policy.stop(plan)
                    })
                    .unwrap();
                let packet: Json =
                    serde_json::from_slice(&fs::read(outbox_file(&service)).unwrap()).unwrap();
                assert_eq!(packet["block"], hash_text(service.at.block_id));
            }
        }
        let (done, during) = wait_rx.recv_timeout(IO_WAIT).unwrap();
        assert_eq!(
            during,
            Err(mpsc::RecvTimeoutError::Timeout),
            "{checkpoint:?}"
        );
        assert_ne!(service.at, done.recv_timeout(IO_WAIT).unwrap());
        publisher.join().unwrap();
    }
}
