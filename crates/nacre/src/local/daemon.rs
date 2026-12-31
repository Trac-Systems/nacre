//! Foreground owner of an approved data directory and its checked node.

use std::{
    io::{self, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

#[cfg(unix)]
use std::os::unix::net::SocketAddr;
#[cfg(any(test, windows))]
use std::time::Instant;

use nacre_codec::Hash;
use nacre_crypto::Net;
use nacre_order::{
    Rejection,
    node::{
        At, Check, Coordinator,
        capacity::{self, Host, Source},
    },
};
use nacre_p2p::{
    DataProtocol, Hello, Route, Sidecar, SidecarConfig, SidecarMessage, message::LogLevel,
};

#[cfg(unix)]
use super::connection::{available_descriptors, sidecar_listener_allowance};
#[cfg(all(unix, any(test, nacre_nt1_cli_test)))]
use crate::failure::ListenerCapacity;
#[cfg(test)]
use crate::status::local_definition;
use crate::{
    failure::Failure,
    mining::host::Host as _,
    status::{Objects, definition_root, read_installed},
};

use super::{
    admit::{Admission, Hosting},
    auth::{Auth, DataLock},
    branch::read_code,
    codec::{OperationCodec, Value},
    connection::{ListenError, Listeners},
    jobs::{Jobs, operations::Imports},
    journal::Journal,
    launcher::{Launcher, RootKind, approved_for_start},
    manifest::schema::Code,
    obligations::Obligations,
    page::Pager,
    private,
    spend::journal_error,
    status,
    stop::Stop,
    telemetry::{TransportEvent, TransportStartup},
};
use super::{service_host::ServiceHost, upgrades::Governance};
// The checked-node subsystems are Unix hosts. A Windows node runs the
// foreground daemon without them.
use nacre_order::node::Select;

use super::light::Light;
use super::{
    chat::Chat,
    export::Exports,
    follow::{self, Follow},
    network::{Network, RelaySetting},
    retention::{self, Archive},
    serve, snapshots,
    source::{
        diagnostics::node::Probes,
        install::{self, Models},
    },
};
// The checks host (10), the training host (13) and the session policy (20)
// are hosted on both platforms.
use super::{
    session::Sessions,
    source::check::node::Checks,
    training_host::{self, TrainingHost},
};

pub(super) struct Node(
    pub(super) Coordinator<Objects>,
    pub(super) Pager,
    pub(super) super::roots::Root,
    pub(super) Options,
    pub(super) Hash,
    pub(super) Obligations,
    pub(super) Stop,
    pub(super) Jobs,
    pub(super) Imports,
    // Fields from 9 on are the checked-node subsystems, hosted on every
    // platform, so every field keeps its position.
    pub(super) Probes,
    pub(super) Checks,
    pub(super) Models,
    pub(super) Option<Archive>,
    pub(super) TrainingHost,
    pub(super) Exports,
    pub(super) Chat,
    pub(super) Network,
    pub(super) Follow,
    pub(super) Governance,
    pub(super) ServiceHost,
    pub(super) Sessions,
    pub(super) super::item_disputes::Queue,
    pub(super) Arc<super::miner::Statistics>,
    pub(super) super::safety_reads::SafetyReads,
);

/// Node field 13's type, for the narrow training policy the wallet owners read
/// (`human_tx::training_policy`).
pub(super) type TrainingField = TrainingHost;

#[derive(Clone, Copy)]
pub(super) struct Options {
    pub(super) kind: &'static str,
    pub(super) check: Option<Check>,
    pub(super) home_router: bool,
    /// `--relay`: blind relay mode 2 for this run.
    pub(super) relay: bool,
}

#[cfg(windows)]
pub(super) mod windows;

impl Options {
    pub(super) fn from_fields(fields: &Value) -> Result<Self, Code> {
        let relay = fields.get("relay") == Some(&Value::Bool(true));
        let kind = match fields.get("kind").and_then(Value::as_str).unwrap_or("full") {
            "full" => "full",
            "serving" => "serving",
            "archive" => "archive",
            "light" => "light",
            "sampler" => "sampler",
            _ => return Err(Code::Unsupported),
        };
        let home_router = fields.get("home_router") == Some(&Value::Bool(true));
        let check = match (kind, fields.get("check")) {
            ("light" | "sampler", Some(_)) => return Err(Code::InvalidArgument),
            // A light node or sampler has no transport to configure.
            ("light" | "sampler", None) if home_router || relay => return Err(Code::Unsupported),
            ("light" | "sampler", None) => None,
            (_, None) => Some(Check::Sample),
            (_, Some(value)) => match value.as_str() {
                Some("all") => Some(Check::All),
                Some("sample") => Some(Check::Sample),
                _ => return Err(Code::InvalidArgument),
            },
        };
        Ok(Self {
            kind,
            check,
            home_router,
            relay,
        })
    }

    pub(super) fn check_label(&self) -> &'static str {
        match self.check {
            Some(Check::All) => "all",
            Some(Check::Sample) => "sample",
            None => "none",
        }
    }

    #[cfg(unix)]
    fn sidecar_config(&self, runtime: &Path, data: &Path) -> SidecarConfig {
        let mut config = SidecarConfig::new(
            runtime.join("bare"),
            runtime.join("main.js"),
            data.join("sidecar"),
        );
        config.home_router = self.home_router;
        config
    }
}

pub(super) fn run(data: Option<&Path>, fields: Value, json: bool) -> Result<(), Failure> {
    let options = Options::from_fields(&fields).map_err(Failure::Interface)?;
    let chat = super::openai::Start::requested(&fields)?;
    let launcher = approved_for_start(data)?;
    if data.is_some()
        && fields.as_object().is_some_and(|fields| fields.is_empty())
        && let Some(status) = runtime()?.block_on(launcher.running_status())?
    {
        let mut out = io::stdout().lock();
        return if json {
            let envelope = OperationCodec::new("node/status")?.encode_result(&status)?;
            crate::failure::write_json_envelope(out, &envelope)
        } else {
            write!(
                out,
                "{}",
                super::client::human_status(&status).map_err(output_failure)?
            )
        }
        .map_err(output_failure);
    }
    run_foreground(&launcher, options, json, None, None, chat, None, || Ok(()))
}

#[cfg(unix)]
pub(super) fn run_inherited(data: &Path, fields: Value, id: &str) -> Result<(), Failure> {
    let options = Options::from_fields(&fields).map_err(Failure::Interface)?;
    let launcher = approved_for_start(Some(data))?;
    run_foreground(
        &launcher,
        options,
        true,
        Some(id),
        None,
        Default::default(),
        None,
        || Ok(()),
    )
}

#[cfg(windows)]
pub(super) fn run_inherited(
    launcher: &Launcher,
    fields: Value,
    id: &str,
    ready: impl FnOnce() -> io::Result<()>,
) -> Result<(), Failure> {
    let options = Options::from_fields(&fields).map_err(Failure::Interface)?;
    run_foreground(
        launcher,
        options,
        true,
        Some(id),
        None,
        Default::default(),
        None,
        ready,
    )
}

/// The host-configured `mining run`. The one writer for the approved root
/// serves its checked node as `node start` does and runs the host miner
/// beside it until an accepted `node/stop`. It reports MiningStatus.
pub(super) fn run_mining(data: Option<&Path>, fields: Value, json: bool) -> Result<(), Failure> {
    let mining = super::miner::MiningConfig::from_fields(&fields)?;
    let options =
        Options::from_fields(&Value::Object(Default::default())).map_err(Failure::Interface)?;
    let launcher = approved_for_start(data)?;
    run_foreground(
        &launcher,
        options,
        json,
        None,
        Some(mining),
        Default::default(),
        None,
        || Ok(()),
    )
}

/// `nacre reporter run`: the reporter's own checked follower. It opens the
/// reporter's data root as `node start --check all` does, follows peers
/// over its own transport and relays what the reporter publishes, and
/// runs one reporter cycle per checked head beside the node's owners.
pub(super) fn run_reporter(
    data: &Path,
    reporter: super::reporter::Run,
    json: bool,
) -> Result<(), Failure> {
    let options = Options {
        kind: "full",
        check: Some(Check::All),
        home_router: false,
        relay: false,
    };
    let launcher = approved_for_start(Some(data))?;
    run_foreground(
        &launcher,
        options,
        json,
        None,
        None,
        Default::default(),
        Some(reporter),
        || Ok(()),
    )
}

/// Nonces per rowless template. Each range rebuilds the template on the
/// current parent with a fresh host time.
const MINING_RANGE: u64 = 4096;

#[allow(
    clippy::too_many_arguments,
    reason = "A start also takes the reporter hosted beside the checked node."
)]
fn run_foreground(
    launcher: &Launcher,
    mut options: Options,
    json: bool,
    job: Option<&str>,
    mining: Option<super::miner::MiningConfig>,
    chat: super::openai::Start,
    reporter: Option<super::reporter::Run>,
    ready: impl FnOnce() -> io::Result<()>,
) -> Result<(), Failure> {
    let data = launcher.root(RootKind::Data)?;
    // The operator's service caps hold before any store opens or worker
    // starts, for preflight and mining alike.
    let limits = super::limits::read(launcher.config())?;
    let applied = (!limits.is_empty())
        .then(|| super::limits::apply(limits))
        .transpose()?;
    let monitor = applied.map(|applied| Arc::new(super::limits::Monitor::new(applied)));
    // The operator's read allowlist for agents holds from the start on. A
    // list that cannot be read as written refuses the start.
    let agent_reads = super::agent_reads::read(launcher.config())?;
    // The standing agent consent must parse at start; afterwards each
    // request that would wait for a decision reads the file again.
    super::agent_standing::read(launcher.config())?;
    let openai = chat.port;
    // The OpenAI-compatible endpoint runs over a checked node's model.
    if openai.is_some() && options.check.is_none() {
        return Err(Failure::Usage(
            "--openai-port needs a node kind with a checked model: full, serving or archive.",
        ));
    }
    // Refuse an unconfigured payout before opening the node. The miner
    // keeps the archive's recorded check mode.
    let checked = mining
        .map(|mining| mining.checked(launcher.config()))
        .transpose()?;
    // The threads the file asks for, as the page saved them.
    let workers = checked.map_or_else(super::miner::workers, |(_, workers)| workers);
    let mining = checked.map(|(mining, _)| mining);
    // Move a replaced network before any store opens (spec 13 §3.1). The
    // writer lock of a switch stays held into startup.
    let held = super::network_switch::start(launcher, job.is_none())?;
    if mining.is_some() {
        options.check = recorded_check(data)?.or(options.check);
    }
    #[cfg(unix)]
    let (storage, mut transport, _bundle) = prepare_unix(launcher, data, options, job)?;
    #[cfg(unix)]
    if options.check.is_none() {
        return run_follower(
            launcher,
            data,
            storage,
            options.kind,
            json,
            job,
            agent_reads.unwrap_or_default(),
            held,
            ready,
        );
    }
    // A light or sampler follower has no sidecar.
    #[cfg(windows)]
    if options.check.is_none() {
        return run_follower(
            launcher,
            data,
            options.kind,
            json,
            job,
            agent_reads.unwrap_or_default(),
            held,
            ready,
        );
    }
    #[cfg(windows)]
    let (_storage_pin, bundle) = {
        let storage = data.private_directory().map_err(data_root_io)?;
        data.check_writer_path(launcher.data_path())
            .map_err(data_root_io)?;
        let bundle =
            windows::PackagedBare::discover(&std::env::current_exe().map_err(unavailable_io)?)?;
        (storage, bundle)
    };
    #[cfg(windows)]
    let storage = launcher.data_path();
    #[cfg(windows)]
    let mut transport = bundle.config(options, storage);
    let (mut node, auth_lock, splits) = open_at(launcher, &options, &Host, storage, held)?;
    #[cfg(all(windows, nacre_nt1_cli_test))]
    windows::fixture_pending(data, &mut node)?;
    let pin = node.0.read_status().map_err(startup_failure)?;
    let at = pin.snapshot().head;
    let genesis = pin.genesis().hash();
    let net = Net::new(at.network, at.fork).map_err(|_| Failure::Interface(Code::Unverified))?;
    let protocol = DataProtocol::for_parameters(pin.parameters());
    let domain = replay_domain(at, genesis, protocol, &splits)?;
    let route = domain.route;
    // The saved blind relay setting, `--relay` for this run, and the relay
    // limits of the node's config.
    let relay = RelaySetting::saved(data)
        .map_err(|error| {
            if error.kind() == io::ErrorKind::InvalidData {
                Failure::Interface(Code::Unverified)
            } else {
                data_root_io(error)
            }
        })?
        .for_run(options.relay);
    let relay_limits = super::relay_service::node_limits(launcher.config())?;
    #[cfg(unix)]
    if let Some(config) = &mut transport {
        config.domains.push(domain.clone());
        relay.configure(config, relay_limits);
    }
    #[cfg(windows)]
    {
        transport.domains.push(domain.clone());
        relay.configure(&mut transport, relay_limits);
        #[cfg(nacre_nt1_cli_test)]
        windows::fixture_transport(data, &mut transport)?;
    }
    drop(splits);
    #[cfg(all(unix, nacre_nt1_cli_test))]
    if descriptor_fixture::selected().is_some()
        || descriptor_fixture::row(data).is_some_and(|(stage, _)| stage == "node-open")
    {
        let (_, envelope) = node_startup(&node)?;
        let output = if let Some(id) = job {
            super::launch_job::write_status(data, id, &envelope)
        } else {
            crate::failure::write_json_envelope(io::stdout().lock(), &envelope)
        };
        return output.map_err(output_failure);
    }
    let runtime = runtime()?;
    runtime.block_on(async {
        #[cfg(windows)]
        bundle.revalidate().map_err(input_io)?;
        #[cfg(windows)]
        let (sidecar, transport_status) = windows::start_sidecar(data, transport)?;
        #[cfg(windows)]
        let listeners = Listeners::bind(0, data).map_err(bind_failure)?;
        #[cfg(unix)]
        let listeners = {
            #[cfg(all(unix, nacre_nt1_cli_test))]
            let _pressure = descriptor_fixture::hold(data, "listener");
            Listeners::bind(0, data, launcher.data_path(), storage)
                .await
                .map_err(bind_failure)?
        };
        let auth = Auth::start_locked(data, launcher.config().clone(), net, auth_lock)?;
        #[cfg(all(unix, nacre_nt1_cli_test))]
        let _journal_pressure = descriptor_fixture::hold(data, "journal");
        let mut journal = Journal::open(data).map_err(journal_startup_failure)?;
        node.provision_grants(&mut journal, net)?;
        node.13.release_settled_openings(&node.5, &mut journal)?;
        #[cfg(all(unix, nacre_nt1_cli_test))]
        let _sidecar_pressure = descriptor_fixture::hold(data, "sidecar");
        #[cfg(unix)]
        let allowance = transport
            .as_ref()
            .map(|_| {
                let baseline = available_descriptors(data.launcher_dir())?;
                sidecar_listener_allowance(Some(baseline))
            })
            .transpose()
            .map_err(Failure::ListenerCapacity)?;
        #[cfg(unix)]
        let (sidecar, transport_status) = start_sidecar(data, transport)?;
        // A miner on a shared network needs its transport. Without one the
        // node would stay up and never produce, so it refuses the start.
        #[cfg(unix)]
        if mining.is_some_and(|mining| !mining.isolated) && sidecar.is_none() {
            return Err(Failure::StatusRead {
                code: Code::Unavailable,
                message: "Mining needs a running transport.",
                hint: "Check the sidecar bundle and sidecar/startup.log, then start mining again."
                    .into(),
            });
        }
        #[cfg(unix)]
        let transported = sidecar.is_some();
        // A Windows node starts only with its transport.
        #[cfg(windows)]
        let transported = true;
        load_network(&mut node, net)?;
        node.16.use_relay(relay);
        node.23.refresh(&node.0);
        let network = node.16.clone();
        network.record(TransportEvent::Startup(transport_status));
        if let Some(applied) = applied {
            network.record(TransportEvent::Caps(applied));
        }
        if let Some(reads) = agent_reads {
            network.record(TransportEvent::AgentReads(reads));
        }
        let transport_status = transport_status.text();
        // Open the follow session before the connection limit is measured,
        // so its store and staging descriptors are counted.
        #[cfg(unix)]
        let session = match sidecar {
            Some(sidecar) => {
                network
                    .attach(sidecar, domain.clone())
                    .map_err(unavailable_io)?;
                Some(follow::Session::open(storage, domain))
            }
            None => None,
        };
        #[cfg(windows)]
        let session = {
            network
                .attach(sidecar, domain.clone())
                .map_err(unavailable_io)?;
            Some(follow::Session::open(storage, domain))
        };
        #[cfg(unix)]
        let connection_limit = listeners
            .connection_limit(transported.then_some(allowance).flatten())
            .map_err(Failure::ListenerCapacity)?;
        if !node.17.has_job(net) {
            // The checked node owns following even when no client grant has
            // been installed. Use the host's CLI principal when selected.
            let principal = Launcher::subject(launcher.config(), super::grants::Client::Cli)
                .map_or_else(|_| "operator".to_owned(), |subject| subject.principal);
            let mut id = [0; 32];
            getrandom::fill(&mut id).map_err(|_| Code::Internal)?;
            node.17.start(&principal, net, id)?;
        }
        let (status, envelope) = node_startup(&node)?;
        let shutdown = node.6.subscribe();
        node.15.set_wait(chat.wait);
        let admission = Arc::new(
            Admission::new(auth, journal, node, Hosting::Standalone)
                .with_reads(agent_reads.unwrap_or_default())
                .with_standing(super::agent_standing::Source::config(
                    launcher.config().clone(),
                )),
        );
        let openai = super::openai::start(openai, data, &admission).await?;
        // The mining supervisor is separate from the node supervisor. It
        // reaches the checked node only under the admission lock.
        let data_identity = super::miner::data_identity(launcher.data_path());
        let mut miner = mining
            .map(|mining| super::miner::start(&admission, mining, workers, &data_identity))
            .transpose()?;
        if let Some((miner, _)) = &mut miner {
            if let Some(monitor) = &monitor {
                miner.host_mut().supervise(Arc::clone(monitor));
            }
            // The startup report shows whether work waits, and why.
            miner.host_mut().ready()?;
        }
        let (status, envelope) = match mining {
            Some(mining) => mining_startup(&admission, mining.payout)?,
            None if let Some(listener) = &openai => {
                let mut status = status;
                let Value::Object(fields) = &mut status else {
                    return Err(Code::Internal.into());
                };
                fields.insert(
                    "openai".to_owned(),
                    super::openai::status(Some(listener.port())),
                );
                let envelope = OperationCodec::new("node/status")
                    .and_then(|codec| codec.encode_result(&status))
                    .map_err(Failure::Interface)?;
                (status, envelope)
            }
            None => (status, envelope),
        };
        let port = publish_port(launcher, data, &listeners)?;
        #[cfg(windows)]
        let imports = Imports::start_worker(&admission)?;
        let output = if let Some(id) = job {
            super::launch_job::write_status(data, id, &envelope)
        } else if json {
            let _ = writeln!(io::stderr().lock(), "{transport_status}");
            crate::failure::write_json_envelope(io::stdout().lock(), &envelope)
        } else {
            write_startup(io::stdout().lock(), &status, port, transport_status)
        };
        if let (Some(openai), None) = (&openai, job) {
            let line = super::openai::startup_line(openai.port());
            let _ = if json {
                writeln!(io::stderr().lock(), "{line}")
            } else {
                writeln!(io::stdout().lock(), "{line}")
            };
        }
        let output = output
            .map_err(output_failure)
            .and_then(|()| ready().map_err(output_failure));
        if output.is_ok() {
            super::network_switch::ready(data);
        }
        #[cfg(windows)]
        if let Err(error) = output {
            imports.abort();
            let _ = imports.await;
            return Err(error);
        }
        #[cfg(unix)]
        output?;
        #[cfg(all(unix, nacre_nt1_cli_test))]
        if descriptor_fixture::row(data).is_some() {
            network.shutdown();
            return Ok(());
        }
        #[cfg(unix)]
        let imports = Imports::start_worker(&admission)?;
        let probes = Probes::start_worker(&admission)?;
        let checks = Checks::start_worker(&admission)?;
        let agents = training_host::agents::start_worker(&admission)?;
        let models = Models::start_worker(&admission)?;
        let exports = Exports::start_worker(&admission)?;
        // The host miner is the one producer of a mining process. It mines
        // the training producer's work itself (spec 08 §11.5).
        let (producer, control) = if miner.is_none() {
            let (producer, control) = start_producers(&admission, launcher, monitor.clone())?;
            (Some(producer), Some(control))
        } else {
            (None, None)
        };
        let chat = Chat::start_worker(&admission)?;
        let disputes = super::item_disputes::worker(Arc::clone(&admission));
        let redemptions = super::tab_redeem::worker(Arc::clone(&admission));
        // Serve retained history to peers only over an attached transport.
        let server = if transported {
            Some(serve::Worker::start(&admission, &network, route)?)
        } else {
            None
        };
        // Relay pending signed items between peers over the same transport.
        let relay = if transported {
            Some(super::relay::Worker::start(&admission, &network)?)
        } else {
            None
        };
        let follower = follow::Worker::start(&admission, session)?;
        // The reporter's cycle runs on the heads this follower checks.
        let reporter = reporter
            .map(|run| super::reporter::Worker::start(&admission, run))
            .transpose()?;
        // Set once the mining thread ends, also by unwinding, so the
        // supervision sees a mining thread that ends before the node stops.
        let ended = miner.as_ref().map(|_| Arc::new(AtomicBool::new(false)));
        let miner = miner
            .map(|(mut miner, halt)| {
                let ended = Ended(ended.clone());
                std::thread::Builder::new()
                    .name("nacre-miner".into())
                    .spawn(move || {
                        let _ended = ended;
                        let result = miner.run(super::miner::host_time, MINING_RANGE, |_| false);
                        // Drain VM work and publish the stopped state.
                        let drained = miner.drain();
                        result.and(drained.map(drop))
                    })
                    .map(|thread| (thread, halt))
            })
            .transpose()
            .map_err(unavailable_io)?;
        #[cfg(unix)]
        let serving = listeners.serve_host(connection_limit, Arc::clone(&admission), shutdown);
        #[cfg(windows)]
        let serving = listeners.serve_host(Arc::clone(&admission), shutdown);
        let outcome = Arc::new(super::limits::Outcome::default());
        let supervision = super::limits::supervise(
            Arc::clone(&admission),
            monitor.clone(),
            ended,
            Arc::clone(&outcome),
        );
        let result = tokio::select! {
            result = serving => result.map_err(unavailable_io),
            never = supervision => match never {},
        };
        if result.is_err() {
            imports.abort();
            probes.abort();
            checks.abort();
            agents.abort();
            models.abort();
            exports.abort();
            if let Some(producer) = &producer {
                producer.abort();
            }
            chat.abort();
        }
        if let Some(openai) = openai {
            if result.is_err() {
                openai.abort();
            }
            openai.finish().await;
        }
        let _ = imports.await;
        #[cfg(windows)]
        {
            let _ = probes.await;
            let _ = checks.await;
            let _ = agents.await;
            let _ = models.await;
            let _ = exports.await;
            if let Some(producer) = producer {
                let _ = producer.await;
            }
            // The miner drains before the stores release.
            let mined = miner.map(|(thread, halt)| {
                halt.request();
                thread.join()
            });
            if let Some(control) = control {
                control.finish();
            }
            let _ = chat.await;
            // As on Unix: close the transport, then let the follower finish
            // its step. The child's own shutdown reply is the run's result.
            // The reporter's last cycle ends before the transport closes.
            if let Some(reporter) = reporter {
                reporter.stop();
            }
            network.shutdown();
            disputes.abort();
            let _ = disputes.await;
            redemptions.abort();
            let _ = redemptions.await;
            follower.stop();
            if let Some(server) = server {
                server.stop();
            }
            if let Some(relay) = relay {
                relay.stop();
            }
            result.and(network.sidecar_shutdown().map_err(unavailable_io))?;
            exit_status(mined, &outcome)
        }
        #[cfg(unix)]
        {
            let _ = probes.await;
            let _ = checks.await;
            let _ = agents.await;
            let _ = models.await;
            let _ = exports.await;
            if let Some(producer) = producer {
                let _ = producer.await;
            }
            // The miner drains before the stores release.
            let mined = miner.map(|(thread, halt)| {
                halt.request();
                thread.join()
            });
            if let Some(control) = control {
                control.finish();
            }
            let _ = chat.await;
            // Close the transport first so a pending exchange returns, then let
            // the follower finish its step. Each step leaves durable state.
            // The reporter's last cycle ends before the transport closes.
            if let Some(reporter) = reporter {
                reporter.stop();
            }
            network.shutdown();
            disputes.abort();
            let _ = disputes.await;
            redemptions.abort();
            let _ = redemptions.await;
            follower.stop();
            if let Some(server) = server {
                server.stop();
            }
            if let Some(relay) = relay {
                relay.stop();
            }
            result?;
            exit_status(mined, &outcome)
        }
    })
}

/// Marks the mining thread ended when dropped, also while unwinding.
struct Ended(Option<Arc<AtomicBool>>);

impl Drop for Ended {
    fn drop(&mut self) {
        if let Some(ended) = &self.0 {
            ended.store(true, Ordering::Release);
        }
    }
}

/// The run's result once the node has stopped: the mining thread's error or
/// panic, else the failure the supervision stopped the node for. Each is an
/// operation failure the service manager sees in the exit status.
/// The producers of a node start without a foreground miner: the training
/// producer, and the control thread the page starts and stops the host
/// miner through. A saved start in the host mining file mines from the
/// node start on. While a page-started miner runs it is the one producer
/// and the training producer waits (spec 08 §11.5).
pub(super) fn start_producers(
    admission: &Arc<Admission<Node>>,
    launcher: &Launcher,
    monitor: Option<Arc<super::limits::Monitor>>,
) -> Result<(tokio::task::JoinHandle<()>, super::miner::Controller), Failure> {
    // A saved start belongs to the data directory it was confirmed for:
    // its approved path and the directory opened there. Another one under
    // the same home, also at the same path, waits for a new start.
    let path = launcher.data_path();
    let start = super::miner::start_identity(path, launcher.root(RootKind::Data)?)
        .map_err(|error| Failure::required_io(error, Code::Unavailable))?;
    let control = super::miner::Controller::start(
        admission,
        monitor,
        launcher.config().clone(),
        (super::miner::data_identity(path), start),
        MINING_RANGE,
    )?;
    if let Some(setup) = super::miner::autostart(launcher.config(), &start) {
        control.order(super::miner::Order::Start(setup.config(), setup.workers()));
    }
    Ok((training_host::start_worker(admission), control))
}

fn exit_status(
    mined: Option<std::thread::Result<Result<(), Code>>>,
    outcome: &super::limits::Outcome,
) -> Result<(), Failure> {
    match mined {
        Some(Ok(Err(code))) => Err(Failure::Interface(code)),
        Some(Err(_)) => Err(Failure::Interface(Code::Internal)),
        _ => outcome
            .failure()
            .map_or(Ok(()), |code| Err(Failure::Interface(code))),
    }
}

pub(super) fn runtime() -> Result<tokio::runtime::Runtime, Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(unavailable_io)
}

#[allow(
    clippy::too_many_arguments,
    reason = "The follower also takes its storage path and the writer of a switch."
)]
fn run_follower(
    launcher: &Launcher,
    data: &super::roots::Root,
    #[cfg(unix)] storage: &Path,
    kind: &str,
    json: bool,
    job: Option<&str>,
    reads: super::agent_reads::AgentReads,
    held: Option<DataLock>,
    ready: impl FnOnce() -> io::Result<()>,
) -> Result<(), Failure> {
    private::check_private_dir(data).map_err(data_root_io)?;
    data.check_writer_path(launcher.data_path())
        .map_err(data_root_io)?;
    let lock = match held {
        Some(lock) => lock,
        None => Auth::lock_data_for_start(data, launcher.config())?,
    };
    // A switch plan found under the writer lock refuses before any store
    // opens.
    #[cfg(unix)]
    super::network_switch::held_gate(data)?;
    let light = Light::open(data, kind == "sampler")?;
    let genesis = light.genesis.at;
    let net = Net::new(genesis.network, genesis.fork).map_err(|_| Code::Unverified)?;
    let status = status::follower(&light);
    let envelope = OperationCodec::new("node/status")?.encode_result(&status)?;
    runtime()?.block_on(async {
        #[cfg(unix)]
        let listeners = Listeners::bind(0, data, launcher.data_path(), storage)
            .await
            .map_err(bind_failure)?;
        #[cfg(windows)]
        let listeners = Listeners::bind(0, data).map_err(bind_failure)?;
        let auth = Auth::start_locked(data, launcher.config().clone(), net, lock)?;
        let journal = Journal::open(data).map_err(journal_startup_failure)?;
        #[cfg(unix)]
        let connection_limit = listeners
            .connection_limit(None)
            .map_err(Failure::ListenerCapacity)?;
        let shutdown = light.stop.subscribe();
        let admission =
            Arc::new(Admission::new(auth, journal, light, Hosting::Standalone).with_reads(reads));
        let port = publish_port(launcher, data, &listeners)?;
        let output = if let Some(id) = job {
            super::launch_job::write_status(data, id, &envelope)
        } else if json {
            crate::failure::write_json_envelope(io::stdout().lock(), &envelope)
        } else {
            write_startup(
                io::stdout().lock(),
                &status,
                port,
                if kind == "sampler" {
                    "Three-archive sampler."
                } else {
                    "Local header feed."
                },
            )
        };
        output.map_err(|error| Failure::startup_io(error, Failure::OutputUnavailable))?;
        ready().map_err(output_failure)?;
        super::network_switch::ready(data);

        #[cfg(unix)]
        let serving = listeners.serve_host(connection_limit, Arc::clone(&admission), shutdown);
        #[cfg(windows)]
        let serving = listeners.serve_host(Arc::clone(&admission), shutdown);
        tokio::select! {
            result = serving => result.map_err(unavailable_io),
            result = refresh_follower(&admission, data) => result,
        }
    })
}

async fn refresh_follower(
    admission: &Admission<Light>,
    data: &super::roots::Root,
) -> Result<(), Failure> {
    let period = Duration::from_secs(1);
    let mut refresh = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        refresh.tick().await;
        let poll = admission.update(|_, light| {
            if let Some(sampler) = &mut light.sampler {
                sampler.begin(data, light.genesis.at)
            } else {
                light.refresh();
                None
            }
        })?;
        if let Some(poll) = poll {
            let reports = {
                let query = poll.query_all();
                tokio::pin!(query);
                loop {
                    tokio::select! {
                        reports = &mut query => break Some(reports),
                        _ = refresh.tick() => {
                            let current = admission.update(|_, light| {
                                light.sampler.as_mut().is_some_and(|sampler| {
                                    sampler.still_current(data, light.genesis.at, &poll)
                                })
                            })?;
                            if !current {
                                break None;
                            }
                        }
                    }
                }
            };
            if let Some(reports) = reports {
                admission.update(|_, light| {
                    if let Some(sampler) = &mut light.sampler {
                        sampler.finish(data, light.genesis.at, poll, reports);
                    }
                })?;
            }
        }
    }
}

fn publish_port(
    launcher: &Launcher,
    data: &super::roots::Root,
    listeners: &Listeners,
) -> Result<u16, Failure> {
    let port = listeners.tcp_addr().port();
    private::replace(data, "api.port", port.to_string().as_bytes()).map_err(unavailable_io)?;
    data.check_writer_path(launcher.data_path())
        .map_err(data_root_io)?;
    Ok(port)
}

fn node_startup(node: &Node) -> Result<(Value, Vec<u8>), Failure> {
    let pin = node.0.read_status().map_err(startup_failure)?;
    let status = status::local(node, &pin)?;
    let envelope = OperationCodec::new("node/status")?.encode_result(&status)?;
    Ok((status, envelope))
}

/// MiningStatus at the head for the startup report, from the same owner
/// as `work/mining-status`.
fn mining_startup(admission: &Admission<Node>, payout: Hash) -> Result<(Value, Vec<u8>), Failure> {
    let status = admission.update(|_, node| {
        let head = node
            .0
            .read(nacre_order::node::Select::Head)
            .map_err(|error| read_code(&error))?
            .snapshot();
        super::mining_reads::status_at(node, head, head.head, payout)
    })??;
    let envelope = OperationCodec::new(super::mining_reads::STATUS)
        .and_then(|codec| codec.encode_result(&status))
        .map_err(Failure::Interface)?;
    Ok((status, envelope))
}

#[cfg(unix)]
fn prepare_unix(
    launcher: &Launcher,
    data: &super::roots::Root,
    options: Options,
    job: Option<&str>,
) -> Result<
    (
        &'static Path,
        Option<SidecarConfig>,
        Option<crate::bundle::SidecarDir>,
    ),
    Failure,
> {
    if job.is_some() {
        data.check_current_directory()
            .map_err(|error| Failure::startup_io(error, Failure::DataRootDenied))?;
    }
    // Only a checked node starts the transport. A follower has no sidecar.
    let bundle = if options.check.is_some() {
        let exe = std::env::current_exe().map_err(unavailable_io)?;
        Some(crate::bundle::sidecar_dir(&exe).map_err(unavailable_io)?)
    } else {
        None
    };
    let mut transport = None;
    if let Some(bundle) = &bundle
        && bundle.path.try_exists().map_err(unavailable_io)?
    {
        transport = Some(options.sidecar_config(&bundle.path, launcher.data_path()));
    }
    check_socket_paths(launcher.data_path(), transport.as_ref())?;
    // This is the foreground process entry point, before starting any
    // threads. The cwd pins the approved inode for path-based writer APIs.
    rustix::process::fchdir(data.launcher_dir()).map_err(|error| data_root_io(error.into()))?;
    // Archive and store libraries also use std's default creation modes.
    // Normalize them to 0600/0700 for the entire dedicated writer process.
    rustix::process::umask(rustix::fs::Mode::RWXG | rustix::fs::Mode::RWXO);
    Ok((Path::new("."), transport, bundle))
}

#[cfg(unix)]
fn check_socket_paths(data: &Path, config: Option<&SidecarConfig>) -> Result<(), Failure> {
    let too_long = |message| Failure::StatusRead {
        code: Code::InvalidArgument,
        message,
        hint: "Approve a data directory with a shorter absolute path.".into(),
    };
    SocketAddr::from_pathname(data.join("api.sock"))
        .map_err(|_| too_long("The local API socket path is too long."))?;
    if let Some(config) = config {
        config
            .check_socket_path()
            .map_err(|_| too_long("The sidecar socket path is too long."))?;
    }
    Ok(())
}

/// The data domain of the checked head. The checked parameters select the
/// protocol: a founding network negotiates and serves only `nacre-data/8`.
fn checked_domain(
    at: At,
    genesis: Hash,
    protocol: DataProtocol,
    splits: &[Rejection],
) -> Result<Hello, Failure> {
    let hello = Hello {
        protocol,
        route: Route {
            net: nacre_p2p::Net {
                network: at.network,
                fork: at.fork,
            },
            genesis,
        },
        split: splits
            .iter()
            .rfind(|split| split.activation <= at.height)
            .map(|split| split.digest),
        // The serving owner's kinds: owner copies and part and comparison
        // proofs of retained checked history.
        kinds: nacre_codec::List::new(serve::kinds(protocol)).expect("served kinds"),
    };
    hello
        .check()
        .map_err(|_| Failure::Interface(Code::Unverified))?;
    Ok(hello)
}

fn replay_domain(
    at: At,
    genesis: Hash,
    protocol: DataProtocol,
    splits: &[Rejection],
) -> Result<Hello, Failure> {
    let mut domain = checked_domain(at, genesis, protocol, splits)?;
    // The operator selected the entire history. Use its topic even while
    // replaying the common prefix, whose checked blocks keep their own Net.
    if let Some(split) = splits.last().filter(|split| split.activation > at.height) {
        domain.route.net.fork = super::upgrades::wire_fork(split.digest);
        domain.split = Some(split.digest);
        domain.check().map_err(|_| Code::Unverified)?;
    }
    Ok(domain)
}

impl Node {
    /// Register the journal grants each approved policy holds for `net`.
    pub(in crate::local) fn provision_grants(
        &mut self,
        journal: &mut Journal,
        net: Net,
    ) -> Result<(), Code> {
        // Local installation failures leave that member disabled. They
        // must never affect consensus or another member's receipt.
        let _ = super::training_keys::reconcile(self, journal);
        let head = self.checked_head()?.height;
        self.13.provision_at(journal, net, head)?;
        self.19.provision(journal, net)?;
        self.20.provision(journal, net)
    }

    /// Rebind local authority after the checked publication crosses a split.
    /// The new domain's grants are provisioned under the same writer, before
    /// any request is admitted under it (spec 08 §11.1). If that fails, the old
    /// domain's authority is still retired and the error is returned.
    pub(in crate::local) fn refresh_domain(
        &mut self,
        auth: &mut Auth,
        journal: &mut Journal,
    ) -> Result<(), Code> {
        let at = self
            .0
            .read_status()
            .map_err(|error| read_code(&error))?
            .snapshot()
            .head;
        self.23.refresh(&self.0);
        super::service_host::refresh(self);
        let net = Net::new(at.network, at.fork).map_err(|_| Code::Unverified)?;
        if net != auth.active_net() {
            let provisioned = self.provision_grants(journal, net);
            auth.set_active_net(net);
            self.17.retire_other_domain(net)?;
            provisioned?;
        } else {
            // Grants the person added to an approval file since the last head
            // register now, and periodic grants begin their next period. A
            // grant that cannot register keeps its earlier terms.
            let _ = self.provision_grants(journal, net);
        }
        Ok(())
    }
}

#[cfg(unix)]
fn start_sidecar(
    data: &super::roots::Root,
    config: Option<SidecarConfig>,
) -> Result<(Option<Sidecar>, TransportStartup), Failure> {
    let directory = data.sidecar().map_err(data_root_io)?;
    private::check_private_dir(&directory).map_err(data_root_io)?;
    let (sidecar, status) = match config {
        Some(config) => {
            directory
                .check_writer_path(&config.data_dir)
                .map_err(data_root_io)?;
            let home_router = config.home_router;
            let sidecar = match Sidecar::spawn_with_start_error(config) {
                Ok(sidecar) => Some(sidecar),
                Err(start) => {
                    let first_reader = start.is_first_reader();
                    let error = start.into_io_error();
                    if first_reader && error.kind() == io::ErrorKind::NotFound {
                        return Err(input_io(error));
                    }
                    if first_reader || Failure::classify_io(&error).is_some() {
                        return Err(unavailable_io(error));
                    }
                    None
                }
            };
            sidecar
                .and_then(|sidecar| {
                    wait_for_transport(&sidecar, home_router).map(|mode| (Some(sidecar), mode))
                })
                .unwrap_or((None, TransportStartup::StartupFailed))
        }
        None => (None, TransportStartup::MissingBundle),
    };
    #[cfg(all(unix, nacre_nt1_cli_test))]
    let _pressure = descriptor_fixture::hold(data, "startup-log");
    private::replace(
        &directory,
        "startup.log",
        format!("{}\n", status.text()).as_bytes(),
    )
    .map_err(unavailable_io)?;
    Ok((sidecar, status))
}

const TRANSPORT_STARTUP: Duration = Duration::from_secs(30);

#[cfg(any(test, windows))]
fn transport_startup_remaining(started: Instant, now: Instant) -> Result<Duration, Code> {
    let remaining = TRANSPORT_STARTUP.saturating_sub(now.saturating_duration_since(started));
    if remaining.is_zero() {
        Err(Code::Unavailable)
    } else {
        Ok(remaining)
    }
}

#[cfg(test)]
#[test]
fn transport_startup_spends_one_thirty_second_window() {
    let start = Instant::now();
    assert_eq!(
        transport_startup_remaining(start, start + Duration::from_millis(29_999)),
        Ok(Duration::from_millis(1))
    );
    for millis in [30_000, 30_001] {
        assert_eq!(
            transport_startup_remaining(start, start + Duration::from_millis(millis)),
            Err(Code::Unavailable)
        );
    }
}

#[cfg(unix)]
fn wait_for_transport(sidecar: &Sidecar, home_router: bool) -> Option<TransportStartup> {
    receive_transport_mode(sidecar, home_router, TRANSPORT_STARTUP)
}

fn receive_transport_mode(
    sidecar: &Sidecar,
    home_router: bool,
    timeout: Duration,
) -> Option<TransportStartup> {
    let expected = TransportStartup::Mode { home_router };
    match sidecar.receive_startup_timeout(timeout).ok()? {
        SidecarMessage::Log {
            level: LogLevel::Info,
            text,
        } if text.as_str() == expected.text() => Some(expected),
        _ => None,
    }
}

fn write_startup(
    mut out: impl Write,
    status: &Value,
    port: u16,
    transport_status: &str,
) -> io::Result<()> {
    let status = super::client::human_status(status)?;
    writeln!(
        out,
        "{status}{transport_status}\nListening on 127.0.0.1:{port}."
    )
}

#[cfg(test)]
pub(super) fn open(
    launcher: &Launcher,
    options: &Options,
    capacity_source: &dyn Source,
) -> Result<(Node, DataLock), Failure> {
    open_at(
        launcher,
        options,
        capacity_source,
        launcher.data_path(),
        None,
    )
    .map(|(node, auth_lock, _)| (node, auth_lock))
}

#[cfg(test)]
pub(super) struct Headroom(pub(super) u128);

#[cfg(test)]
impl Source for Headroom {
    fn disk(&self, _: &Path) -> Option<u128> {
        Some(self.0)
    }

    fn memory(&self) -> Option<u128> {
        Some(self.0)
    }
}

fn open_at(
    launcher: &Launcher,
    options: &Options,
    capacity_source: &dyn Source,
    storage: &Path,
    held: Option<DataLock>,
) -> Result<(Node, DataLock, Vec<Rejection>), Failure> {
    let check = options.check.ok_or(Code::Unsupported)?;
    let data = launcher.root(RootKind::Data)?;
    let path = launcher.data_path();
    private::check_private_dir(data).map_err(data_root_io)?;
    data.check_writer_path(path).map_err(data_root_io)?;
    let (inputs, relative_inputs) = definition_root(data)?;
    // The installed definition selects its own documents and formats: the
    // pinned earlier catalog, or the founding sources installed with it.
    let installed = read_installed(&inputs)?;
    let definition = installed.order_definition();
    let crate::status::Installed {
        bundle,
        table,
        mut objects,
        formats,
    } = installed;
    // A Windows writer takes its lease after the read-only preflight.
    #[cfg(unix)]
    let auth_lock = match held {
        Some(lock) => lock,
        None => Auth::lock_data_for_start(data, launcher.config())?,
    };
    // A switch plan found under the writer lock refuses before any store
    // opens.
    #[cfg(unix)]
    super::network_switch::held_gate(data)?;
    // The coordinator owns these path-based stores. Reject redirected or
    // non-regular entries before handing it the private, approved directory.
    let stores = [
        "chain",
        "exam",
        "model",
        install::DIRECTORY,
        "registrations-v1",
        "upgrades",
    ];
    for name in stores {
        #[cfg(unix)]
        verify_store(&storage.join(name)).map_err(data_root_io)?;
        #[cfg(windows)]
        windows::verify_store(data, name).map_err(data_root_io)?;
    }
    let governance = Governance::open(data)?;
    // An interrupted writer's redo publications are finished under
    // its lease before the archive is read and the root measured; otherwise
    // the read-only preflight would report them pending on every start.
    #[cfg(windows)]
    capacity::recover_startup(storage, &bundle.genesis, capacity_source)
        .map_err(startup_failure)?;
    let archived = Coordinator::<Objects>::archive_rejections(storage, bundle.genesis.hash())
        .map_err(startup_failure)?;
    #[cfg(unix)]
    let established = check_archive_mode(data, check)?;
    #[cfg(unix)]
    let splits = super::upgrades::startup_splits(archived, governance.decisions()?, established)?;
    // The recorded split decisions must agree with the archive before the
    // read-only preflight; they are checked again under the writer lease.
    #[cfg(windows)]
    {
        let established = check_archive_mode(data, check)?;
        super::upgrades::startup_splits(archived, governance.decisions()?, established)?;
    }
    let admitted = node_preflight(
        storage,
        &bundle.genesis,
        &table,
        capacity_source,
        &mut objects,
    );
    // A plan measured on a replaced root says nothing about the approved
    // one, so the root is rechecked before the plan's result is reported.
    data.check_writer_path(path).map_err(data_root_io)?;
    admitted?;
    #[cfg(unix)]
    let replayed = archive_head(data, path, options, established)?;
    let tokenizer = inputs.open_dir("tokenizer").map_err(input_io)?;
    let tokenizer =
        nacre_text::Tokenizer::load_files(|file| tokenizer.open_read(file)).map_err(|error| {
            match error {
                nacre_text::Error::Io(error) => input_io(error),
                _ => Code::Unverified.into(),
            }
        })?;
    let pager = Pager::new().map_err(unavailable_io)?;
    #[cfg(windows)]
    let auth_lock = match held {
        Some(lock) => lock,
        None => Auth::lock_data_for_start(data, launcher.config())?,
    };
    // Repeat the mode check while holding the writer lease. Another node may
    // have initialized the archive during the read-only preflight.
    #[cfg(windows)]
    let (splits, established) = {
        let established = check_archive_mode(data, check)?;
        let archived = Coordinator::<Objects>::archive_rejections(storage, bundle.genesis.hash())
            .map_err(startup_failure)?;
        let splits =
            super::upgrades::startup_splits(archived, governance.decisions()?, established)?;
        (splits, established)
    };
    // An archive node replays its established history under the lease.
    #[cfg(windows)]
    let replayed = archive_head(data, path, options, established)?;
    data.check_writer_path(path).map_err(data_root_io)?;
    let tokenizer = Arc::new(tokenizer);
    // Under the daemon's root lock and after its admission, the writer lease
    // file lets the archive lease `chain/writer` rather than the locked root
    // (spec 12 §2). It is created last, so a refused startup leaves no writer.
    #[cfg(unix)]
    nacre_order::node::prepare_writer_lease(storage).map_err(startup_failure)?;
    #[cfg(unix)]
    let node = if storage == Path::new(".") {
        Coordinator::open_in_pinned_cwd(
            &bundle,
            &table,
            Arc::clone(&tokenizer),
            objects,
            splits.clone(),
            check,
        )
    } else {
        Coordinator::open(
            storage,
            &bundle,
            &table,
            Arc::clone(&tokenizer),
            objects,
            splits.clone(),
            check,
        )
    }
    .map_err(startup_failure)?;
    #[cfg(windows)]
    let node = Coordinator::open(
        storage,
        &bundle,
        &table,
        Arc::clone(&tokenizer),
        objects,
        splits.clone(),
        check,
    )
    .map_err(startup_failure)?;
    data.check_writer_path(path).map_err(data_root_io)?;
    // A history chosen on the terminal after a finality stop takes effect
    // here, journaled before the node follows any peer (spec 06 Finality and
    // recovery).
    let mut node = node;
    super::finality::resume(&governance, &mut node)?;
    let archive = if options.kind == "archive" && node.conflict().is_none() {
        let head = node.read(Select::Head).map_err(startup_failure)?;
        let replayed = match replayed {
            Some(at) => at,
            None => snapshots::replay(data, path, Select::Head, &tokenizer)?,
        };
        Some(Archive::promote(
            path,
            splits.clone(),
            Arc::clone(&tokenizer),
            replayed,
            head.at(),
        )?)
    } else {
        None
    };
    let mut obligations = Obligations::open(data)?;
    super::exam_post::reconcile(&node, &mut obligations)?;
    // Admission keeps this publisher locked through service and connection drain.
    let mut jobs = Jobs::open_checked(data)?;
    jobs.recover_model_update(&storage.join(install::DIRECTORY), Code::Unavailable)?;
    let network = open_network(data)?;
    let follow = Follow::open(data, storage, bundle.genesis.hash())?;
    let mut node = Node(
        node,
        pager,
        data.clone(),
        *options,
        definition,
        obligations,
        Stop::new(),
        jobs,
        Imports::new(launcher.root(RootKind::Import).ok().cloned()),
        Probes::new(storage.join("model")),
        Checks::new(storage.join("model"), bundle.rules.clone(), formats),
        Models::new(storage),
        archive,
        TrainingHost::open(data)?
            .with_agent_storage(path)
            .with_models(
                launcher.config(),
                super::agent::Models::read(launcher.config())?,
            ),
        Exports::new(
            storage,
            storage.join(relative_inputs).join("tokenizer"),
            launcher.root(RootKind::Import).ok().cloned(),
            launcher.export_root(),
        ),
        Chat::new(tokenizer, storage.join("model")),
        network,
        follow,
        governance,
        ServiceHost::open(data, launcher.root(RootKind::Import).ok().cloned())?,
        Sessions::open(data)?,
        Default::default(),
        Default::default(),
        Default::default(),
    )
    .sample_budget();
    let _ = super::service_host::resume(&mut node);
    if node.0.conflict().is_none() {
        node.18.stage_inputs(&node.0)?;
        if node.12.is_some() {
            retention::publish_snapshot(&node)?;
        } else if options.kind == "full" {
            retention::prune(&node)?;
        }
    }
    Ok((node, auth_lock, splits))
}

/// The head an archive node's established history replays to, unless the
/// inspection needs a head repair first.
fn archive_head(
    data: &super::roots::Root,
    path: &Path,
    options: &Options,
    established: bool,
) -> Result<Option<At>, Failure> {
    if options.kind == "archive" && established {
        snapshots::inspect(data, path, |node| {
            if node.conflict().is_some() || node.inspection_needs_head_repair() {
                Ok(None)
            } else {
                node.read(Select::Head).map(|pin| Some(pin.at()))
            }
        })
    } else {
        Ok(None)
    }
}

/// The transport owner. Its saved state loads after the startup budget.
pub(super) fn open_network(data: &super::roots::Root) -> Result<Network, Failure> {
    Ok(Network::open(data.clone()))
}

/// Saved manual keys and the follow job. A damaged record stops startup.
fn load_network(node: &mut Node, net: Net) -> Result<(), Failure> {
    node.16.load().map_err(|error| {
        if error.kind() == io::ErrorKind::InvalidData {
            Failure::Interface(Code::Unverified)
        } else {
            data_root_io(error)
        }
    })?;
    node.17.load(net)
}

/// The daemon's startup preflight (spec 12 §2): one plan for preflight and
/// startup (the bootstrap plan), with a fresh root's genesis catalog measured
/// from the node's own local inputs. A damaged root (a missing committed
/// record, a damaged catalog marker, a catalog object missing from the local
/// inputs) is refused as missing data.
pub(super) fn node_preflight(
    storage: &Path,
    genesis: &nacre_rules::Genesis,
    table: &nacre_rules::ParameterTable,
    capacity_source: &dyn Source,
    objects: &mut Objects,
) -> Result<(), Failure> {
    capacity::preflight_local_with_catalog(storage, genesis, table, capacity_source, objects)
        .and_then(capacity::Report::admit)
        .map_err(startup_failure)
}

/// The check mode recorded in an existing archive identity, if any.
pub(super) fn recorded_check(data: &super::roots::Root) -> Result<Option<Check>, Failure> {
    use std::io::Read;

    let mut identity = match data.open_read("chain/00000000000000000000.nbe") {
        Ok(identity) => identity,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(input_io(error)),
    };
    // archive_rejections has validated the identity. The check byte follows
    // the archive magic, the sealed-record boundary (formats 2 and 3 only,
    // spec 12 §2) and the genesis hash.
    let mut magic = [0; b"D21-NODE-1".len()];
    identity.read_exact(&mut magic).map_err(input_io)?;
    #[cfg(windows)]
    if !matches!(&magic, b"D21-NODE-1" | b"D21-NODE-2" | b"D21-NODE-3") {
        return Err(Failure::Interface(Code::Unverified));
    }
    let boundary = if &magic == b"D21-NODE-1" { 0 } else { 8 };
    let mut header = [0; 8 + 32 + 1];
    let header = &mut header[8 - boundary..];
    identity.read_exact(header).map_err(input_io)?;
    #[cfg(windows)]
    if header[header.len() - 1] > 1 {
        return Err(Failure::Interface(Code::Unverified));
    }
    Ok(Some(if header[header.len() - 1] == 1 {
        Check::All
    } else {
        Check::Sample
    }))
}

/// Whether an archive identity exists. It must record the requested mode.
fn check_archive_mode(data: &super::roots::Root, requested: Check) -> Result<bool, Failure> {
    // archive_rejections has validated the identity.
    let recorded = recorded_check(data)?;
    if recorded.is_some_and(|recorded| recorded != requested) {
        #[cfg(windows)]
        return Err(Failure::Interface(Code::Unverified));
        #[cfg(unix)]
        return Err(Failure::StatusRead {
            code: Code::Unverified,
            message: "The requested check mode differs from the archive's recorded mode.",
            hint: "For a full audit, approve a fresh data directory with the same genesis inputs and replay from genesis using nacre node start --data PATH --kind archive --check all.".into(),
        });
    }
    Ok(recorded.is_some())
}

#[cfg(unix)]
fn verify_store(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    fn visit(path: &Path, metadata: std::fs::Metadata) -> io::Result<()> {
        if metadata.uid() != nix::unistd::Uid::effective().as_raw() || metadata.mode() & 0o022 != 0
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if metadata.is_dir() {
            for entry in path.read_dir()? {
                let entry = entry?;
                visit(&entry.path(), entry.metadata()?)?;
            }
        } else if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    match path.symlink_metadata() {
        Ok(metadata) if metadata.is_dir() => visit(path, metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(io::ErrorKind::PermissionDenied.into()),
        Err(error) => Err(error),
    }
}

pub(super) fn startup_failure(error: nacre_order::node::Failure) -> Failure {
    match error {
        #[cfg(unix)]
        nacre_order::node::Failure::CapacityPending(report) => Failure::CapacityPending(report),
        #[cfg(unix)]
        nacre_order::node::Failure::DiskShortage { .. } => Failure::CapacityShort,
        #[cfg(windows)]
        nacre_order::node::Failure::CapacityPending(report) => {
            if report.fit() == capacity::Fit::Short {
                Failure::Interface(Code::LimitExceeded)
            } else {
                Failure::Interface(Code::Unavailable)
            }
        }
        #[cfg(windows)]
        nacre_order::node::Failure::DiskShortage { .. } => Failure::Interface(Code::LimitExceeded),
        nacre_order::node::Failure::Io(error)
        | nacre_order::node::Failure::Model(nacre_store::Error::Io(error))
        | nacre_order::node::Failure::Exam(nacre_exam::Error::Text(nacre_text::Error::Io(error))) => {
            match error.downcast::<nacre_order::node::Failure>() {
                Ok(error) => startup_failure(error),
                Err(error) => input_io(error),
            }
        }
        other => Failure::Interface(read_code(&other)),
    }
}

fn input_io(error: io::Error) -> Failure {
    #[cfg(unix)]
    return Failure::input_io(error);
    #[cfg(windows)]
    {
        let fallback = if error.kind() == io::ErrorKind::NotFound {
            Code::MissingData
        } else {
            Code::Unverified
        };
        super::grants::host_io(error, fallback)
    }
}

fn data_root_io(error: io::Error) -> Failure {
    #[cfg(unix)]
    return Failure::startup_io(error, Failure::DataRootDenied);
    #[cfg(windows)]
    return super::grants::host_io(error, Code::PermissionDenied);
}

fn unavailable_io(error: io::Error) -> Failure {
    #[cfg(unix)]
    return Failure::required_io(error, Code::Unavailable);
    #[cfg(windows)]
    return super::grants::host_io(error, Code::Unavailable);
}

fn output_failure(error: io::Error) -> Failure {
    #[cfg(unix)]
    return Failure::startup_io(error, Failure::OutputUnavailable);
    #[cfg(windows)]
    return super::grants::host_io(error, Code::Unavailable);
}

fn journal_startup_failure(error: super::journal::Error) -> Failure {
    match error {
        #[cfg(unix)]
        super::journal::Error::Io(error) => Failure::required_io(error, Code::Internal),
        #[cfg(windows)]
        super::journal::Error::Io(error) => super::grants::host_io(error, Code::Internal),
        error => Failure::Interface(journal_error(error)),
    }
}

fn bind_failure(error: ListenError) -> Failure {
    match error {
        #[cfg(unix)]
        ListenError::Bind(error)
            if error.raw_os_error() == Some(rustix::io::Errno::PERM.raw_os_error()) =>
        {
            Failure::ListenerBindDenied
        }
        ListenError::Bind(error) | ListenError::Setup(error) => {
            let code = if error.kind() == io::ErrorKind::AddrInUse {
                Code::Busy
            } else {
                Code::Unavailable
            };
            #[cfg(unix)]
            return Failure::startup_io(error, code.into());
            #[cfg(windows)]
            return super::grants::host_io(error, code);
        }
        #[cfg(unix)]
        ListenError::Unverified(_) => Code::Unverified.into(),
        #[cfg(windows)]
        ListenError::Capacity(error) => Failure::Interface(error.code()),
    }
}

pub(super) fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(key, value)| (key.into(), value))
            .collect(),
    )
}

#[cfg(all(test, unix))]
pub(super) mod tests;

#[cfg(all(test, windows))]
#[path = "daemon/tests/windows.rs"]
pub(super) mod tests;

#[cfg(all(unix, any(all(test, target_os = "macos"), nacre_nt1_cli_test)))]
pub(crate) mod descriptor_fixture;
