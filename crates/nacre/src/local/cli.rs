//! Command-line binding for the shared operation manifest.

use std::{collections::BTreeMap, ffi::OsString, path::Path, process::ExitCode};

use crate::{
    agent::jobs::{self, AgentInput},
    failure::Failure,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_crypto::{DEFAULT_KEY_BYTES, Key};

use super::{
    codec::{OperationCodec, Value, decode_document},
    launcher::Launcher,
    manifest::{
        Field, OPERATIONS, Operation,
        entries::{ALIASES, LOCAL_ENTRIES, LocalEntry},
        schema::Code,
    },
};

const ARGUMENTS: Failure = Failure::Usage("Invalid operation arguments.");
const START_OPTIONS: Failure = Failure::Usage("Invalid node start options.");

/// Operations reserved for a person that have their own terminal command.
/// The dashboard names the command only for these.
pub(super) fn terminal(operation: &str) -> bool {
    matches!(
        operation,
        grant::SETUP
            | grant::CLOSE
            | "chain/dispute"
            | "upgrade/propose"
            | "upgrade/reject"
            | super::finality::RECOVER
            | "work/pledge"
            | "work/repair-submit"
            | "safety/preview"
            | "safety/prepare"
    ) || super::human_tx::Operation::cli(operation).is_some()
        || super::human_tx::op43::cancel_tag(operation).is_some()
        || matches!(operation, "wallet/escrow-release" | "wallet/escrow-refund")
        || OPERATIONS
            .iter()
            .any(|row| row.name == operation && super::human_tx::action_command::tag(row).is_some())
}

enum Command {
    Remote(&'static Operation),
    Local(&'static LocalEntry),
}

impl Command {
    fn find(args: &[&str]) -> Option<(Self, usize)> {
        let matches = |name: &str, separator| {
            let mut end = 0;
            for word in name.split(separator) {
                if args.get(end) != Some(&word) {
                    return None;
                }
                end += 1;
            }
            Some(end)
        };
        for &(alias, canonical) in ALIASES {
            if let Some(end) = matches(alias, ' ') {
                let row = OPERATIONS.iter().find(|row| row.name == canonical)?;
                return Some((Self::Remote(row), end));
            }
        }
        for row in LOCAL_ENTRIES {
            if let Some(end) = matches(row.command, ' ') {
                return Some((Self::Local(row), end));
            }
        }
        OPERATIONS
            .iter()
            .find_map(|row| matches(row.name, '/').map(|end| (Self::Remote(row), end)))
    }
}

struct Invocation<'a> {
    command: Command,
    data: Option<&'a Path>,
    fields: BTreeMap<String, Value>,
    agent: Option<AgentInput<'a>>,
}

impl<'a> Invocation<'a> {
    fn parse(args: &'a [OsString]) -> Result<Self, Failure> {
        let mut data = None;
        let mut words = Vec::with_capacity(args.len());
        let mut remaining = args.iter();
        while let Some(arg) = remaining.next() {
            if arg == "--data" {
                if data.is_some() {
                    return Err(Failure::Usage("Repeated global option."));
                }
                let path = remaining
                    .next()
                    .and_then(|path| path.to_str())
                    .filter(|path| !path.is_empty() && !path.starts_with("--"))
                    .ok_or(Failure::Usage("Expected a data directory."))?;
                data = Some(Path::new(path));
            } else {
                words.push(arg.to_str().ok_or(ARGUMENTS)?);
            }
        }
        let (mut command, end) =
            Command::find(&words).ok_or(Failure::Usage("Unknown command or invalid arguments."))?;
        let args = &words[end..];
        let mut agent = None;
        let fields = match command {
            Command::Local(entry) if entry.command == "agent" => {
                agent = Some(AgentInput::parse(args)?);
                BTreeMap::new()
            }
            Command::Local(entry) if entry.command == "node start" => {
                node_start_options(entry.fields, args, |name| std::env::var_os(name))?
            }
            Command::Local(entry) => match parse_fields(entry.fields.iter(), &[], args) {
                Ok(fields) => fields,
                // The dashboard's approval route shares the console command's
                // spelling. Given the route's own flags, the route answers.
                Err(failure) => {
                    let row = OPERATIONS
                        .iter()
                        .find(|row| {
                            super::auth::approvals::is_route(row.name)
                                && row.name.replace('/', " ") == entry.command
                        })
                        .ok_or(failure)?;
                    command = Command::Remote(row);
                    parse_fields(row.fields(), &[], args)?
                }
            },
            Command::Remote(row) if matches!(row.name, "model/slices-preview" | "model/export") => {
                export_fields(row, args)?
            }
            Command::Remote(row) => {
                let operands = match row.name {
                    "work/parent-status" | "work/release-status" => &["commit"][..],
                    "work/mining-status" | "work/mining-exposure" | "work/mining-templates" => {
                        &["payout"]
                    }
                    "model/diff" => &["from", "to"][..],
                    "upgrade/reject" => &["proposal"],
                    _ => &[],
                };
                parse_fields(row.fields(), operands, args)?
            }
        };
        Ok(Self {
            command,
            data,
            fields,
            agent,
        })
    }

    fn execute(
        self,
        json: bool,
        request: impl FnMut(
            Option<&Path>,
            &OperationCodec,
            &[u8],
        ) -> Result<super::client::Response, Failure>,
    ) -> Result<ExitCode, Failure> {
        self.execute_with_start(
            json,
            request,
            super::daemon::run,
            // The host-configured keyless runner beside the served node.
            super::daemon::run_mining,
            |reply, json| reply.report(json, false, None),
        )
    }

    fn execute_with_start(
        self,
        json: bool,
        mut request: impl FnMut(
            Option<&Path>,
            &OperationCodec,
            &[u8],
        ) -> Result<super::client::Response, Failure>,
        start: impl FnOnce(Option<&Path>, Value, bool) -> Result<(), Failure>,
        mine: impl FnOnce(Option<&Path>, Value, bool) -> Result<(), Failure>,
        report_agent: impl FnOnce(super::client::Response, bool) -> ExitCode,
    ) -> Result<ExitCode, Failure> {
        match self.command {
            Command::Local(entry) if entry.command == "mcp" => {
                super::mcp::run(self.data)?;
                Ok(ExitCode::SUCCESS)
            }
            Command::Local(entry) if entry.command == "node start" => {
                start(self.data, Value::Object(self.fields), json)?;
                Ok(ExitCode::SUCCESS)
            }
            Command::Local(entry) if entry.command == "node stop-check" => {
                let codec = OperationCodec::new("node/status")?;
                let (running, pending) = match request(self.data, &codec, b"{}") {
                    Ok(response) => (
                        true,
                        response
                            .into_data()?
                            .get("pending")
                            .cloned()
                            .ok_or(Code::Internal)?,
                    ),
                    Err(Failure::DaemonUnavailable | Failure::NoDataRoot) => (false, Value::Null),
                    Err(error) => return Err(error),
                };
                let result = super::daemon::object([
                    ("running", Value::Bool(running)),
                    ("pending", pending),
                ]);
                if json {
                    let data = super::codec::encode_document(&result, entry.result)?;
                    let data = std::str::from_utf8(&data).map_err(|_| Code::Internal)?;
                    Ok(crate::failure::success_json(data))
                } else {
                    let text = super::client::human_result(&result).map_err(|_| Code::Internal)?;
                    Ok(crate::failure::success(&text, false))
                }
            }
            Command::Local(entry) if entry.command == "node provision" => {
                super::provision::run(self.data, &Value::Object(self.fields), json)
            }
            // The foreground runner is host-configured. It has no remote,
            // MCP or wallet-signing entry.
            Command::Local(entry) if entry.command == "mining run" => {
                mine(self.data, Value::Object(self.fields), json)?;
                Ok(ExitCode::SUCCESS)
            }
            Command::Local(entry) if entry.command == "agent" => {
                let agent = self.agent.ok_or(ARGUMENTS)?;
                let codec = OperationCodec::new(jobs::START).map_err(Failure::Interface)?;
                let body = agent_request(&codec, agent, |member| {
                    use super::launcher::{RootKind, approved};

                    let launcher = approved(self.data)?;
                    let root = launcher.root(RootKind::Import)?;
                    jobs::read_agent_file(root, member)
                })?;
                Ok(report_agent(request(self.data, &codec, &body)?, json))
            }
            Command::Local(entry)
                if matches!(entry.command, "approval approve" | "approval cancel") =>
            {
                super::auth::decision::run(
                    self.data,
                    &Value::Object(self.fields),
                    entry.command == "approval cancel",
                    json,
                )?;
                Ok(ExitCode::SUCCESS)
            }
            Command::Local(entry) if entry.command == "dashboard" => {
                super::dashboard::run(self.data, &Value::Object(self.fields), json)?;
                Ok(ExitCode::SUCCESS)
            }
            Command::Local(entry) if entry.command == "wallet create" => {
                create_wallet(self.data, &self.fields, json)
            }
            Command::Local(entry)
                if matches!(entry.command, "wallet restore" | "wallet create-account") =>
            {
                recover_wallet(self.data, entry.command, &self.fields, json)
            }
            Command::Local(entry)
                if matches!(
                    entry.command,
                    "wallet backup" | "wallet export-key" | "wallet unlock"
                ) =>
            {
                wallet_custody_command(self.data, entry.command, &self.fields, json)
            }
            Command::Local(entry) if entry.command == "mining key-create" => {
                create_mining_key(self.data, json)
            }
            Command::Local(entry)
                if matches!(
                    entry.command,
                    "wallet approve-request" | "wallet join-request"
                ) =>
            {
                super::training_keys::review::run(
                    self.data,
                    &Value::Object(self.fields),
                    entry.command == "wallet join-request",
                    json,
                )
            }
            Command::Local(entry) if entry.command == "wallet training-access" => {
                super::grants::access::run(self.data, json)
            }
            Command::Local(entry) if entry.command == "wallet session-key-new" => {
                super::session_key::run(self.data, &self.fields, json)
            }
            Command::Local(entry) if entry.command == "wallet training-grant" => {
                let grant = training_request(&Value::Object(self.fields))?;
                training_grant(self.data, grant, json)
            }
            Command::Local(entry) if entry.command == "exam prepare" => {
                super::exam_post::prepare(self.data, &Value::Object(self.fields), json)
            }
            Command::Local(entry) if entry.command == "exam open-seal" => super::human_tx::run(
                self.data,
                super::human_tx::Operation::OpenSeal,
                &Value::Object(self.fields),
                json,
            ),
            Command::Local(entry) if entry.command == "wallet sign" => super::human_tx::run(
                self.data,
                super::human_tx::Operation::Sign,
                &Value::Object(self.fields),
                json,
            ),
            Command::Local(_) => {
                if let Some(path) = self.data {
                    Launcher::for_data(path)?;
                }
                Err(Failure::Unsupported)
            }
            // The human CLI funds, revokes and closes the one mining grant
            // locally. RPC and MCP keep their human-action-required guard.
            Command::Remote(row) if matches!(row.name, grant::SETUP | grant::CLOSE) => {
                let codec = OperationCodec::new(row.name).map_err(Failure::Interface)?;
                let fields = Value::Object(self.fields);
                codec.encode_request(&fields).map_err(|_| ARGUMENTS)?;
                let Value::Object(fields) = fields else {
                    return Err(ARGUMENTS);
                };
                grant::command(self.data, row.name, &fields, json)
            }
            // The human decision runs on the stopped node's private terminal.
            Command::Remote(row) if row.name == "upgrade/reject" => {
                OperationCodec::new(row.name)
                    .map_err(Failure::Interface)?
                    .encode_request(&Value::Object(self.fields.clone()))
                    .map_err(|_| ARGUMENTS)?;
                super::human_tx::op65::reject(self.data, &self.fields, json)
            }
            // The history choice runs on the stopped node's terminal (spec 13 §3).
            Command::Remote(row) if row.name == super::finality::RECOVER => {
                OperationCodec::new(row.name)
                    .map_err(Failure::Interface)?
                    .encode_request(&Value::Object(self.fields.clone()))
                    .map_err(|_| ARGUMENTS)?;
                super::finality::recover(self.data, &self.fields, json)
            }
            Command::Remote(row) if row.name == "upgrade/propose" => {
                OperationCodec::new(row.name)
                    .map_err(Failure::Interface)?
                    .encode_request(&Value::Object(self.fields.clone()))
                    .map_err(|_| ARGUMENTS)?;
                super::human_tx::op63::propose(self.data, &self.fields, json)
            }
            Command::Remote(row) => {
                let codec = OperationCodec::new(row.name).map_err(Failure::Interface)?;
                let input = Value::Object(self.fields);
                let body = codec.encode_request(&input).map_err(|_| ARGUMENTS)?;
                if let Some(result) =
                    super::human_tx::safety::cli(self.data, row.name, &input, json)
                {
                    return result;
                }
                if let Some(tag) = super::human_tx::action_command::tag(row) {
                    return super::human_tx::action_command::run(self.data, tag, &input, json);
                }
                if row.name == "chain/dispute" {
                    return super::human_tx::op55::run(self.data, &input, json);
                }
                if let Some(tag) = super::human_tx::op43::cancel_tag(row.name) {
                    return super::human_tx::op43::run(self.data, tag, &input, json);
                }
                match row.name {
                    "wallet/escrow-release" => {
                        return super::human_tx::op42::run(self.data, 14, &input, json);
                    }
                    "wallet/escrow-refund" => {
                        return super::human_tx::op42::run(self.data, 15, &input, json);
                    }
                    _ => {}
                }
                if let Some(operation) = super::human_tx::Operation::cli(row.name) {
                    return super::human_tx::run(self.data, operation, &input, json);
                }
                if row.role.human_guarded() {
                    return Err(Failure::Interface(
                        super::manifest::schema::Code::HumanActionRequired,
                    ));
                }
                let response = request(self.data, &codec, &body)?;
                let companion = if json {
                    None
                } else {
                    response
                        .mining_display(&codec)
                        .map(|display| {
                            let (codec, body) = display.request(None);
                            let first = request(self.data, &codec, &body);
                            let current = display
                                .continuation(&first)
                                .map(|(codec, body)| request(self.data, &codec, &body));
                            display.render(first, current)
                        })
                        .or_else(|| {
                            // The cancellation and frozen Plan of exam/plan, with
                            // the frozen roster of exam/plan-view (spec 05 Plan and
                            // View reads).
                            let display = response.plan_display(&codec)?;
                            let (codec, body) = display.request()?;
                            let trials = request(self.data, &codec, &body);
                            let roster =
                                display.roster(|codec, body| request(self.data, codec, body));
                            let mut shown = display.render(trials, roster);
                            if let Some(costs) = display
                                .budget_display(|codec, body| request(self.data, codec, body))
                            {
                                shown.push_str(&costs);
                            }
                            Some(shown)
                        })
                };
                Ok(response.report(json, super::status::is_read(row.name), companion.as_deref()))
            }
        }
    }
}

#[cfg(all(test, unix))]
pub(crate) mod private_archive {
    use std::{io, net::SocketAddrV4, num::NonZeroUsize, sync::Arc};

    use nacre_crypto::Net;
    use nacre_order::{
        Trial,
        node::{At, Check, Coordinator, MiningMode, capacity},
    };

    use super::super::{
        admit::{Admission, Hosting},
        auth::Auth,
        branch::read_code,
        connection::{self, Listeners},
        daemon::{Node, Options, node_preflight, startup_failure},
        follow::Follow,
        grants::Client,
        jobs::{Jobs, operations::Imports},
        journal::Journal,
        launcher::RootKind,
        manifest::schema::Code,
        miner,
        obligations::{Assignment, Enrollment, Kind, Obligations, Observation},
        page::Pager,
        private,
        roots::{Root, WriterLock},
        source::{check::node::Checks, diagnostics::node::Probes},
        status,
        stop::Stop,
        trials::deadline_value,
    };
    use super::*;
    use crate::{genesis, mining::lifecycle::SigningState, status::Objects};

    /// The approved data root selected by the typed `node start` arm. It
    /// holds the single writer lock from approval until the node drops.
    pub(crate) struct Approved<'a> {
        pub(crate) path: &'a Path,
        pub(crate) data: &'a Root,
        pub(crate) kind: &'static str,
        pub(crate) check: Check,
        options: Options,
        config: &'a Root,
        lock: WriterLock,
    }

    /// Exercise the real typed local arm and hold its writer guard from
    /// approval through the private callback.
    pub(crate) fn preflight(
        args: &[OsString],
        config: &Root,
        open: impl FnOnce(Approved<'_>) -> Result<(), Failure>,
    ) -> Result<ExitCode, Failure> {
        let invocation = Invocation::parse(args)?;
        if !matches!(invocation.command, Command::Local(entry) if entry.command == "node start") {
            return Err(Code::Unsupported.into());
        }
        invocation.execute_with_start(
            true,
            |_, _, _| Err(Code::Unsupported.into()),
            |selected, fields, _| {
                let options = Options::from_fields(&fields)?;
                let check = options.check.ok_or(Code::Unsupported)?;
                // Home router configuration stays deferred (spec 11 §7).
                if options.home_router {
                    return Err(Code::Unsupported.into());
                }
                let launcher =
                    Launcher::from_config(config, selected.ok_or(Failure::DataRootDenied)?)?;
                let data = launcher.root(RootKind::Data)?;
                let path = launcher.data_path();
                let lock = Auth::lock_data_for_start(data, config)?;
                data.check_writer_path(path).map_err(data_root_io)?;
                open(Approved {
                    path,
                    data,
                    kind: options.kind,
                    check,
                    options,
                    config,
                    lock,
                })
            },
            |_, _, _| Err(Code::Unsupported.into()),
            |_, _| unreachable!(),
        )
    }

    /// One checked private node on its approved root, before it serves.
    pub(crate) struct Opened {
        node: Node,
        lock: WriterLock,
        data: Root,
        config: Root,
        path: std::path::PathBuf,
        net: Net,
        /// The CLI JSON envelope the foreground writer reports at startup.
        pub(crate) envelope: Vec<u8>,
        pub(crate) at: At,
        pub(crate) genesis: nacre_codec::Hash,
    }

    /// Open the archive from the checked raw definition and the typed inventory
    /// under the approved root. The approved `tokenizer` directory supplies
    /// the tokenizer files that the raw loader checked.
    pub(crate) fn open(
        approved: Approved<'_>,
        checked: &genesis::Checked,
    ) -> Result<Opened, Failure> {
        let Approved {
            path,
            data,
            check,
            options,
            config,
            lock,
            ..
        } = approved;
        private::check_private_dir(data).map_err(data_root_io)?;
        data.check_writer_path(path).map_err(data_root_io)?;
        let bundle = &checked.bundle;
        let table = &checked.parameters;
        let splits = Coordinator::<Objects>::archive_rejections(path, bundle.genesis.hash())
            .map_err(startup_failure)?;
        // The daemon's startup preflight for the sealed journal (spec 12 §2),
        // with a fresh root's genesis catalog measured from the node's own
        // local inputs.
        let mut objects = Objects::inventory(data.open_dir("objects").map_err(Failure::input_io)?);
        let admitted = node_preflight(path, &bundle.genesis, table, &capacity::Host, &mut objects);
        // A plan measured on a replaced root says nothing about the approved
        // one, so the root is rechecked before the plan's result is reported.
        data.check_writer_path(path).map_err(data_root_io)?;
        admitted?;
        let tokenizer = data.open_dir("tokenizer").map_err(Failure::input_io)?;
        let tokenizer = nacre_text::Tokenizer::load_files(|file| tokenizer.open_read(file))
            .map_err(|error| match error {
                nacre_text::Error::Io(error) => Failure::input_io(error),
                _ => Code::Unverified.into(),
            })?;
        if tokenizer.id() != bundle.genesis.tokenizer {
            return Err(Code::WrongBranch.into());
        }
        data.check_writer_path(path).map_err(data_root_io)?;
        // The approval holds the root's start lock, so the archive leases
        // `chain/writer` as under the daemon (spec 12 §2).
        nacre_order::node::prepare_writer_lease(path).map_err(startup_failure)?;
        let tokenizer = Arc::new(tokenizer);
        let coordinator = Coordinator::open(
            path,
            bundle,
            table,
            Arc::clone(&tokenizer),
            objects,
            splits,
            check,
        )
        .map_err(startup_failure)?;
        let definition = checked.formats.catalog()[6].definition;
        data.check_writer_path(path).map_err(data_root_io)?;
        let node = Node(
            coordinator,
            Pager::new().map_err(|error| Failure::required_io(error, Code::Unavailable))?,
            data.clone(),
            options,
            definition,
            Obligations::open(data)?,
            Stop::new(),
            Jobs::open_checked(data)?,
            Imports::new(None),
            Probes::new(path.join("model")),
            Checks::new(
                path.join("model"),
                bundle.rules.clone(),
                checked.formats.clone(),
            ),
            crate::local::source::install::Models::new(path),
            None,
            crate::local::training_host::TrainingHost::open(data)?,
            Default::default(),
            crate::local::chat::Chat::new(tokenizer, path.join("model")),
            super::super::daemon::open_network(data)?,
            Follow::open(data, path, bundle.genesis.hash())?,
            crate::local::upgrades::Governance::open(data)?,
            crate::local::service_host::ServiceHost::open(data, None)?,
            crate::local::session::Sessions::open(data)?,
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .sample_budget();
        let (at, genesis) = {
            let pin = node.0.read_status().map_err(startup_failure)?;
            (pin.snapshot().head, pin.genesis().hash())
        };
        let net = Net::new(at.network, at.fork).map_err(|_| Code::Unverified)?;
        let envelope = envelope(&node)?;
        Ok(Opened {
            node,
            lock,
            data: data.clone(),
            config: config.clone(),
            path: path.to_owned(),
            net,
            envelope,
            at,
            genesis,
        })
    }

    /// The private node served on real loopback TCP and Unix listeners
    /// through the existing listener admission.
    pub(crate) struct Serving {
        launcher: Launcher,
        data: Root,
        path: std::path::PathBuf,
        tcp: SocketAddrV4,
        unix: std::path::PathBuf,
        stop: tokio::sync::watch::Sender<bool>,
        task: tokio::task::JoinHandle<io::Result<()>>,
        admission: Arc<Admission<Node>>,
    }

    /// The startup status envelope, from the same owner as `node/status`.
    fn envelope(node: &Node) -> Result<Vec<u8>, Failure> {
        let pin = node.0.read_status().map_err(startup_failure)?;
        let status = status::local(node, &pin)?;
        OperationCodec::new("node/status")
            .and_then(|codec| codec.encode_result(&status))
            .map_err(Failure::Interface)
    }

    impl Opened {
        /// Re-read the startup envelope. Work VM readiness is live telemetry.
        pub(crate) fn refresh(&mut self) -> Result<(), Failure> {
            self.envelope = envelope(&self.node)?;
            Ok(())
        }

        /// Stage `count` keyless payment blocks with real work on the
        /// checked tip, follow them under the archive's check mode and
        /// republish the startup envelope.
        pub(crate) fn extend(
            &mut self,
            count: u64,
            producer: nacre_codec::Hash,
        ) -> Result<(), Failure> {
            let mut parent = self
                .node
                .0
                .read_status()
                .map_err(startup_failure)?
                .snapshot()
                .head
                .block_id;
            for _ in 0..count {
                parent = self
                    .node
                    .0
                    .stage_fixture_payment(parent, producer)
                    .map_err(startup_failure)?;
            }
            self.node.0.follow([]).map_err(startup_failure)?;
            self.refresh()
        }

        pub(crate) async fn serve(self) -> Result<Serving, Failure> {
            let Self {
                node,
                lock,
                data,
                config,
                path,
                net,
                ..
            } = self;
            let listeners = Listeners::bind(0, &data, &path, &path)
                .await
                .map_err(|error| match error {
                    connection::ListenError::Bind(error)
                    | connection::ListenError::Setup(error) => {
                        Failure::required_io(error, Code::Unavailable)
                    }
                    connection::ListenError::Unverified(_) => Code::Unverified.into(),
                })?;
            let auth = Auth::start_locked(&data, config.clone(), net, lock)?;
            let journal = Journal::open(&data).map_err(|_| Code::Internal)?;
            let limit = listeners
                .connection_limit(None)
                .map_err(Failure::ListenerCapacity)?;
            let tcp = listeners.tcp_addr();
            let unix = listeners.unix_path().to_owned();
            // An accepted `node/stop` closes the listeners as in the daemon.
            // The harness can also close them without the guarded owner.
            let mut accepted = node.6.subscribe();
            let admission = Arc::new(Admission::new(auth, journal, node, Hosting::Standalone));
            let (stop, mut harness) = tokio::sync::watch::channel(false);
            let (close, shutdown) = tokio::sync::watch::channel(false);
            let forward = tokio::spawn(async move {
                tokio::select! {
                    _ = accepted.wait_for(|stopped| *stopped) => {}
                    _ = harness.wait_for(|stopped| *stopped) => {}
                }
                let _ = close.send(true);
            });
            let serve = listeners.serve_host(limit, Arc::clone(&admission), shutdown);
            let task = tokio::spawn(async move {
                let result = serve.await;
                forward.abort();
                result
            });
            Ok(Serving {
                launcher: Launcher::from_config(&config, &path)?,
                data,
                path,
                tcp,
                unix,
                stop,
                task,
                admission,
            })
        }
    }

    impl Serving {
        pub(crate) fn tcp_addr(&self) -> SocketAddrV4 {
            self.tcp
        }

        pub(crate) fn unix(&self) -> &Path {
            &self.unix
        }

        /// The CLI's own host path: select, attach and read over the
        /// approved Unix socket. Returns the exact response bytes.
        pub(crate) async fn cli(&self, operation: &str) -> Result<Vec<u8>, Failure> {
            let codec = OperationCodec::new(operation)?;
            let response = self.launcher.request(&codec, b"{}", Client::Cli).await?;
            Ok(response.into_safe_bytes()?)
        }

        /// Attach over the Unix socket with the host bootstrap. `edit`
        /// changes the selected CLI subject's request before it is sent.
        pub(crate) async fn attach(
            &self,
            operations: &[&str],
            seconds: u64,
            edit: impl FnOnce(&mut serde_json::Value),
        ) -> Result<serde_json::Value, Failure> {
            let bootstrap = Auth::read_bootstrap_for_request(&self.data)?;
            let subject = Launcher::subject_for_start(self.launcher.config(), Client::Cli)?;
            let mut attach = serde_json::json!({
                "principal": subject.principal,
                "client": "cli",
                "network": subject.net.network_id(),
                "fork": subject.net.fork_id(),
                "operations": operations,
                "seconds": seconds,
            });
            edit(&mut attach);
            let stream = tokio::net::UnixStream::connect(&self.unix)
                .await
                .map_err(|error| Failure::required_io(error, Code::Unavailable))?;
            let reply = connection::exchange(
                stream,
                "/v1/auth/attach",
                &bootstrap,
                attach.to_string().as_bytes(),
            )
            .await?;
            serde_json::from_slice(&reply.body).map_err(|_| Code::Internal.into())
        }

        /// Read over loopback TCP with only a scoped handle.
        pub(crate) async fn tcp(
            &self,
            handle: &str,
            operation: &str,
        ) -> Result<serde_json::Value, Failure> {
            self.post(handle, operation, b"{}").await
        }

        /// Close the listeners and wait for the server and its writer lock.
        pub(crate) async fn stop(self) -> io::Result<()> {
            let _ = self.stop.send(true);
            self.task.await.map_err(io::Error::other)?
        }

        /// Wait for the listeners an accepted `node/stop` closed. The node
        /// and its stores stay open until every supervisor releases them.
        pub(crate) async fn closed(self) -> io::Result<Released> {
            let result = self.task.await.map_err(io::Error::other)?;
            result.map(|()| Released(self.admission))
        }

        /// Forced interruption: end the server without the guarded owner.
        pub(crate) async fn interrupt(self) {
            self.task.abort();
            let _ = self.task.await;
        }

        /// Return true after an accepted stop has blocked admission.
        pub(crate) fn stopping(&self) -> Result<bool, Code> {
            self.admission
                .update(|_, node| node.6.check_open().is_err())
        }

        /// Send one request over the Unix socket with a scoped handle and
        /// return its decoded reply.
        pub(crate) async fn unix_request(
            &self,
            handle: &str,
            operation: &str,
        ) -> Result<serde_json::Value, Failure> {
            let stream = tokio::net::UnixStream::connect(&self.unix)
                .await
                .map_err(|error| Failure::required_io(error, Code::Unavailable))?;
            let reply =
                connection::exchange(stream, &format!("/v1/{operation}"), handle, b"{}").await?;
            serde_json::from_slice(&reply.body).map_err(|_| Code::Internal.into())
        }

        /// Write a whole `node/stop` request and disconnect before its reply.
        pub(crate) async fn stop_and_disconnect(&self, handle: &str) -> io::Result<()> {
            use tokio::io::AsyncWriteExt;
            let mut stream = tokio::net::UnixStream::connect(&self.unix).await?;
            let json = super::super::http::JSON;
            let head = format!(
                "POST /v1/node/stop HTTP/1.1\r\nHost: localhost\r\nContent-Type: {json}\r\nAccept: {json}\r\nContent-Length: 2\r\nAuthorization: Bearer {handle}\r\nConnection: close\r\n\r\n{{}}"
            );
            stream.write_all(head.as_bytes()).await?;
            stream.shutdown().await
        }

        /// Stage `count` keyless payment blocks with real work on the
        /// checked ancestor at `height` and follow them under the trusted
        /// daemon entry. A lower height than the tip forks the branch. An
        /// accepted stop refuses before any block is written.
        pub(crate) fn stage(
            &self,
            height: Option<u64>,
            count: u64,
            producer: nacre_codec::Hash,
        ) -> Result<At, Failure> {
            self.admission
                .update(|_, node| {
                    node.6.check_open()?;
                    let pin = node.0.read_status().map_err(startup_failure)?;
                    let mut parent = match height {
                        Some(height) => pin.ancestor(height).map_err(startup_failure)?.block_id,
                        None => pin.snapshot().head.block_id,
                    };
                    for _ in 0..count {
                        parent = node
                            .0
                            .stage_fixture_payment(parent, producer)
                            .map_err(startup_failure)?;
                    }
                    node.0.follow([]).map_err(startup_failure)?;
                    let head = node
                        .0
                        .read_status()
                        .map_err(startup_failure)?
                        .snapshot()
                        .head;
                    Ok(head)
                })
                .map_err(Failure::from)?
        }

        /// The checked trial that opens at `start` on the current tip.
        pub(crate) fn trial(&self, start: u64) -> Result<Trial, Failure> {
            self.admission
                .update(|_, node| {
                    let pin = node.0.read_status().map_err(startup_failure)?;
                    pin.trial(start).map_err(startup_failure)
                })
                .map_err(Failure::from)?
        }

        /// The live trial starts on the current checked tip.
        pub(crate) fn trial_starts(&self) -> Result<std::ops::RangeInclusive<u64>, Failure> {
            self.admission
                .update(|_, node| {
                    let pin = node.0.read_status().map_err(startup_failure)?;
                    Ok(pin.trial_starts())
                })
                .map_err(Failure::from)?
        }

        /// Hand one duty the recovery owner read from its durable journal to the
        /// obligations owner under the admission lock, with its exact protected
        /// material.
        /// The record is enrolled at the finalized checked point and assigned
        /// at the checked tip. An exposed duty stays consumed.
        pub(crate) fn adopt(
            &self,
            duty: &crate::training::recovery::Duty,
            material: &[u8],
        ) -> Result<(), Code> {
            self.admission.update(|_, node| {
                let pin = node.0.read_status().map_err(|error| read_code(&error))?;
                node.5.adopt(
                    PRINCIPAL,
                    &pin,
                    duty,
                    blake3::hash(&duty.id).into(),
                    material,
                )
            })?
        }

        /// One unsent duty with no recovered history, for the guarded shutdown
        /// test.
        pub(crate) fn enroll(
            &self,
            id: nacre_codec::Hash,
            edit: bool,
            assignment: Option<Trial>,
            material: &[u8],
        ) -> Result<(), Code> {
            use crate::training::{Allowance, recovery};

            self.adopt(
                &recovery::Duty {
                    id,
                    kind: if edit {
                        recovery::Kind::Edit
                    } else {
                        recovery::Kind::Exam
                    },
                    trial: assignment,
                    state: recovery::State::Unsent,
                    exposed: false,
                    ever_included: false,
                    disclosures: Vec::new(),
                    reserved: Allowance {
                        work: 0,
                        scratch: 0,
                    },
                    expiry: None,
                },
                material,
            )
        }

        /// Assign a checked trial to an enrolled record.
        pub(crate) fn assign(&self, id: nacre_codec::Hash, deadline: Trial) -> Result<(), Code> {
            self.admission.update(|_, node| {
                let pin = node.0.read_status().map_err(|error| read_code(&error))?;
                let at = pin.snapshot().head;
                node.5.observe(
                    PRINCIPAL,
                    &pin,
                    id,
                    Observation::Assigned(Assignment { at, deadline }),
                )
            })?
        }

        /// Close a record: an unsent one as its owner can before
        /// transmission, a consumed one only by the owner's checked terminal
        /// observation at the finalized point.
        pub(crate) fn settle(&self, id: nacre_codec::Hash) -> Result<(), Code> {
            self.admission.update(|_, node| {
                match node.5.discard_unsent(PRINCIPAL, id) {
                    Err(Code::Busy) => {}
                    result => return result,
                }
                let pin = node.0.read_status().map_err(|error| read_code(&error))?;
                let finalized = pin.finalized().map_err(|error| read_code(&error))?;
                node.5
                    .observe(PRINCIPAL, &pin, id, Observation::Settled(finalized))
            })?
        }

        /// The owner's protected material for one record, for byte checks.
        pub(crate) fn material(&self, id: nacre_codec::Hash) -> Result<Vec<u8>, Code> {
            self.admission.update(|_, node| {
                node.5
                    .review(PRINCIPAL, id, |_, material| Ok(material.to_vec()))
            })?
        }

        /// A trial's Deadline as the `node/stop` Busy reply carries it.
        pub(crate) fn deadline(&self, trial: Trial) -> serde_json::Value {
            json(&deadline_value(trial))
        }

        /// Send one request body over loopback TCP with a scoped handle.
        pub(crate) async fn post(
            &self,
            handle: &str,
            operation: &str,
            body: &[u8],
        ) -> Result<serde_json::Value, Failure> {
            let stream = tokio::net::TcpStream::connect(self.tcp)
                .await
                .map_err(|error| Failure::required_io(error, Code::Unavailable))?;
            let reply = connection::exchange_at(
                stream,
                &self.tcp.to_string(),
                &format!("/v1/{operation}"),
                handle,
                body,
            )
            .await?;
            serde_json::from_slice(&reply.body).map_err(|_| Code::Internal.into())
        }

        /// The nearest pending deadline the obligations owner reports.
        pub(crate) fn nearest(&self) -> Result<Option<serde_json::Value>, Code> {
            self.admission
                .update(|_, node| node.5.nearest().map(|trial| json(&deadline_value(trial))))
        }

        /// Host setup: the protected host configuration pins the payout
        /// the foreground runner must use. No grant is configured.
        pub(crate) fn configure_mining(&self, payout: nacre_codec::Hash) -> io::Result<()> {
            let payout = blake3::Hash::from_bytes(payout).to_hex();
            // The private archive has no peers: it mines isolated.
            let fields =
                serde_json::json!({"version": 1, "payout": payout.as_str(), "isolated": true});
            private::replace(
                self.launcher.config(),
                miner::CONFIG,
                fields.to_string().as_bytes(),
            )
        }
    }

    const PRINCIPAL: &str = "operator";

    /// A Deadline as the `node/stop` Busy reply carries it.
    fn json(value: &Value) -> serde_json::Value {
        let bytes =
            super::super::codec::encode_error(Code::Busy, Some(value)).expect("a Deadline encodes");
        let reply: serde_json::Value = serde_json::from_slice(&bytes).expect("deadline JSON");
        reply["error"]["deadline"].clone()
    }

    /// The typed `mining run` arm on the approved root this node holds.
    /// The production mining supervisor is separate from the node
    /// supervisor. It reaches the checked node only under the admission
    /// lock of the trusted daemon entry.
    pub(crate) fn mine(
        args: &[OsString],
        config: &Root,
        serving: &Serving,
    ) -> Result<Miner, Failure> {
        let invocation = Invocation::parse(args)?;
        if !matches!(invocation.command, Command::Local(entry) if entry.command == "mining run") {
            return Err(Code::Unsupported.into());
        }
        let mut miner = None;
        invocation.execute_with_start(
            true,
            |_, _, _| Err(Code::Unsupported.into()),
            |_, _, _| Err(Code::Unsupported.into()),
            |selected, fields, _| {
                let mining = miner::MiningConfig::from_fields(&fields)?.check(config)?;
                let launcher =
                    Launcher::from_config(config, selected.ok_or(Failure::DataRootDenied)?)?;
                // Only the host of this node may mine on it: the selected
                // path and the directory it opens must both be the served
                // root, compared before anything takes a lock in it.
                let data = launcher.root(RootKind::Data)?;
                let opened = data
                    .identity()
                    .map_err(|error| Failure::required_io(error, Code::Unavailable))?;
                let served = serving
                    .admission
                    .update(|_, node| node.2.identity())?
                    .map_err(|error| Failure::required_io(error, Code::Unavailable))?;
                if launcher.data_path() != serving.path || opened != served {
                    return Err(Code::PermissionDenied.into());
                }
                let (started, _halt) = miner::start(
                    &serving.admission,
                    mining,
                    search_workers(),
                    &miner::data_identity(launcher.data_path()),
                )?;
                miner = Some(started);
                Ok(())
            },
            |_, _| unreachable!(),
        )?;
        Ok(miner.expect("the mining arm ran its callback"))
    }

    /// Whether any non-host surface can start mining: an MCP launcher for
    /// `mining run` or a remote operation row under `mining/`.
    pub(crate) fn mining_surfaces() -> (bool, bool) {
        let entry = LOCAL_ENTRIES
            .iter()
            .find(|entry| entry.command == "mining run")
            .expect("the manifest lists the host runner");
        (
            !matches!(entry.mcp, super::super::manifest::entries::McpLocal::None),
            OPERATIONS.iter().any(|row| row.name.starts_with("mining/")),
        )
    }

    pub(crate) use crate::mining::host::Mined;
    pub(crate) use miner::Miner;

    /// The host's own mining view, from the host mining owner.
    #[derive(Debug, PartialEq, Eq)]
    pub(crate) struct HostView {
        pub(crate) parent: nacre_codec::Hash,
        pub(crate) payout: nacre_codec::Hash,
        pub(crate) mode: Option<&'static str>,
        pub(crate) template: Option<nacre_codec::Hash>,
        pub(crate) locked: bool,
    }

    impl Miner {
        /// The host view from `MiningWork::status`.
        pub(crate) fn view(&self) -> Result<HostView, Code> {
            let status = self.status()?;
            Ok(HostView {
                parent: status.node.at.block_id,
                payout: status.node.payout,
                mode: status.node.candidate.mode.map(|mode| match mode {
                    MiningMode::Idle => "idle",
                    MiningMode::Rowless => "rowless",
                    MiningMode::Full => "full",
                    MiningMode::Backed => "backed",
                }),
                template: status.node.candidate.template,
                locked: status.signing == SigningState::Locked,
            })
        }
    }

    /// The harness's local worker allowance for one search.
    fn search_workers() -> NonZeroUsize {
        const SEARCH_WORKERS: NonZeroUsize = NonZeroUsize::new(6).unwrap();
        std::thread::available_parallelism()
            .map_or(NonZeroUsize::MIN, |available| available.min(SEARCH_WORKERS))
    }

    /// The node after its listeners closed. Dropping the last supervisor
    /// handle releases the stores and the writer lock.
    pub(crate) struct Released(Arc<Admission<Node>>);

    impl Released {
        /// Prepare a new record after the stop. A frozen owner refuses.
        pub(crate) fn enroll_after_stop(&self) -> Result<(), Code> {
            self.0.update(|_, node| {
                let pin = node.0.read_status().map_err(|error| read_code(&error))?;
                let at = pin.snapshot().head;
                let enrollment = Enrollment {
                    id: [0xee; 32],
                    submission: [0xef; 32],
                    kind: Kind::Edit,
                    at,
                };
                node.5
                    .prepare(PRINCIPAL, &pin, enrollment, None, b"late opening")
            })?
        }

        /// The number of supervisor handles that still hold the node.
        pub(crate) fn holders(&self) -> usize {
            Arc::strong_count(&self.0)
        }
    }

    fn data_root_io(error: io::Error) -> Failure {
        Failure::startup_io(error, Failure::DataRootDenied)
    }

    pub(crate) async fn request(config: &Root, path: &Path) -> Result<(), Failure> {
        let launcher = Launcher::from_config(config, path)?;
        let codec = OperationCodec::new("node/status")?;
        launcher.request(&codec, b"{}", Client::Cli).await?;
        Ok(())
    }
}

pub(crate) fn agent_request(
    codec: &OperationCodec,
    input: AgentInput<'_>,
    open: impl FnOnce(&str) -> Result<Vec<u8>, Failure>,
) -> Result<Vec<u8>, Failure> {
    let file;
    let raw = match input {
        AgentInput::Inline(raw) => raw.as_bytes(),
        AgentInput::File(member) => {
            file = open(member)?;
            file.as_slice()
        }
    };
    // Only the human entry accepts an omitted signals field. Decode before
    // normalizing so duplicates and fields outside Agent are still rejected.
    let Value::Object(mut agent) = decode_document(
        raw,
        "{source:Select,profile:Label,budget:Budget,signals?:U}",
    )
    .map_err(|code| {
        if code == super::manifest::schema::Code::TooLarge {
            Failure::Interface(code)
        } else {
            ARGUMENTS
        }
    })?
    else {
        return Err(ARGUMENTS);
    };
    agent.entry("signals".into()).or_insert(Value::Integer(0));
    codec
        .encode_request(&Value::Object(BTreeMap::from([(
            "agent".into(),
            Value::Object(agent),
        )])))
        .map_err(Failure::Interface)
}

pub(crate) fn agent_caps(
    principal: &str,
    limits: &super::spend::Limits,
    authority: super::spend::Training,
    requested: Option<super::spend::RequestedBudget>,
    height: super::units::WorkHeight,
) -> Result<(nacre_codec::Hash, super::jobs::Caps), super::manifest::schema::Code> {
    use super::{
        jobs::Caps,
        manifest::schema::Code,
        spend::{Authority, Limits},
    };

    let requested = requested.ok_or(Code::InvalidArgument)?;
    let expiry = limits.expiry.map_or(requested.expiry.0.get(), |end| {
        end.0.get().min(requested.expiry.0.get())
    });
    let caps = Limits {
        grant: limits.grant,
        caps: limits.caps.clone(),
        expiry: limits.expiry,
    }
    .effective(
        Authority::Training(authority),
        Some(requested),
        None,
        height,
        &Default::default(),
    )?;
    Ok((
        super::jobs::principal_key(principal),
        Caps {
            requests: caps.requests,
            fee_cap: caps.amounts.fees.get(),
            spend_cap: caps.amounts.spend.get(),
            expiry: Some(expiry),
        },
    ))
}

#[cfg(all(unix, test))]
pub(crate) fn agent_test_depth() {
    use super::manifest::schema::{Code, JSON_DEPTH};

    for depth in [JSON_DEPTH - 1, JSON_DEPTH, JSON_DEPTH + 1] {
        let nested = format!(
            r#"{{"deep":{}0{}}}"#,
            "[".repeat(depth - 1),
            "]".repeat(depth - 1)
        );
        let result = decode_document(nested.as_bytes(), "JSON");
        if depth <= JSON_DEPTH {
            assert!(result.is_ok());
        } else {
            assert_eq!(result, Err(Code::TooLarge));
        }
    }
}

#[cfg(test)]
pub(crate) fn agent_test_auth(
    data: &Path,
    config: &Path,
    net: nacre_crypto::Net,
    policy: &[u8],
) -> (super::roots::Root, super::auth::Auth) {
    use super::{auth::Auth, grants::POLICY_FILE, private, roots::Root};

    let data = Root::approve_data(data.to_str().unwrap()).unwrap();
    let config = Root::test_approved(config);
    private::replace(&config, POLICY_FILE, policy).unwrap();
    let auth = Auth::start(&data, config, net).unwrap();
    (data, auth)
}

#[cfg(test)]
pub(crate) fn agent_test_handle(
    data: &super::roots::Root,
    auth: &mut super::auth::Auth,
    invoking: super::auth::Invoker<'_>,
    operations: &str,
) -> String {
    use super::{
        auth::{Auth, Peer},
        codec::ControlCodec,
        manifest::entries::CONTROLS,
    };

    let entry = &CONTROLS[0];
    let net = auth.active_net();
    let raw = format!(
        r#"{{"principal":"{}","client":"cli","network":{},"fork":{},"operations":{operations},"seconds":60}}"#,
        invoking.principal,
        net.network_id(),
        net.fork_id(),
    );
    let response = auth
        .dispatch(
            entry.path,
            raw.as_bytes(),
            Peer::test_launcher(invoking),
            Some(&Auth::read_bootstrap(data).unwrap()),
        )
        .unwrap();
    ControlCodec(entry)
        .decode_response(&response)
        .unwrap()
        .get("data")
        .unwrap()
        .get("handle")
        .unwrap()
        .as_str()
        .unwrap()
        .into()
}

#[cfg(test)]
pub(crate) fn agent_test_http<P>(
    admission: &super::admit::Admission<P>,
    operation: &str,
    handle: &str,
    raw: &[u8],
) -> Result<Value, Failure>
where
    P: super::admit::Policy + 'static,
    P::Intent: 'static,
{
    let codec = OperationCodec::new(operation).map_err(Failure::Interface)?;
    let reply = agent_test_reply(admission, operation, handle, raw)?;
    super::client::Response::decode(reply, |body| codec.decode_response(body))?.into_data()
}

#[cfg(all(unix, test))]
pub(crate) fn agent_test_cli<P>(
    admission: &super::admit::Admission<P>,
    handle: &str,
    agent: &str,
    expected: &[u8],
) -> Value
where
    P: super::admit::Policy + 'static,
    P::Intent: 'static,
{
    let args = ["agent".into(), "--agent".into(), agent.into()];
    let mut result = None;
    let exit = Invocation::parse(&args)
        .unwrap()
        .execute_with_start(
            true,
            |_, codec, body| {
                assert_eq!(codec.operation().name, jobs::START);
                assert_eq!(body, expected);
                let client = super::client::Client::new(handle)?;
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async {
                    let (left, right) = tokio::net::UnixStream::pair().unwrap();
                    tokio::join!(
                        client.request(left, codec, body),
                        super::connection::serve_one(admission, right, "localhost", None),
                    )
                    .0
                })
            },
            |_, _, _| unreachable!(),
            |_, _, _| unreachable!(),
            |response, json| {
                let mut output = Vec::new();
                let exit = response.write_output(json, &mut output).unwrap();
                let codec = OperationCodec::new(jobs::START).unwrap();
                result = codec.decode_response(&output).unwrap().get("data").cloned();
                exit
            },
        )
        .unwrap();
    assert_eq!(exit, ExitCode::SUCCESS);
    result.unwrap()
}

#[cfg(test)]
fn agent_test_reply<P>(
    admission: &super::admit::Admission<P>,
    operation: &str,
    handle: &str,
    raw: &[u8],
) -> Result<super::http::Reply, Failure>
where
    P: super::admit::Policy + 'static,
    P::Intent: 'static,
{
    use hyper::{HeaderMap, Method, header};

    let path = format!("/v1/{operation}");
    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, "localhost".parse().unwrap());
    headers.insert(header::ACCEPT, super::http::JSON.parse().unwrap());
    headers.insert(header::CONTENT_TYPE, super::http::JSON.parse().unwrap());
    headers.insert(
        header::CONTENT_LENGTH,
        raw.len().to_string().parse().unwrap(),
    );
    headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {handle}").parse().unwrap(),
    );
    // A private request without a browser origin.
    let request = super::http::Request::validate_with_origin(
        &Method::POST,
        "HTTP/1.1",
        &path,
        &headers,
        "localhost",
        None,
    );
    Ok(request
        .map_err(Failure::Interface)?
        .dispatch(admission, None, raw))
}

fn training_request(input: &Value) -> Result<crate::training::Request, Failure> {
    let field = |key| input.get(key).and_then(Value::as_str).ok_or(ARGUMENTS);
    let hash = |key| blake3::Hash::from_hex(field(key)?).map_err(|_| ARGUMENTS);
    let height = |key| field(key)?.parse::<u64>().map_err(|_| ARGUMENTS);
    let raw = URL_SAFE_NO_PAD
        .decode(field("delegate")?)
        .map_err(|_| ARGUMENTS)?;
    let delegate = Key::from_nbe(&raw, DEFAULT_KEY_BYTES).map_err(|_| ARGUMENTS)?;
    Ok(crate::training::Request {
        anchor: *hash("anchor")?.as_bytes(),
        start: height("start")?,
        trial: height("trial")?,
        author: *hash("author")?.as_bytes(),
        delegate,
    })
}

#[cfg(unix)]
pub(super) fn human_terminal() -> Result<crate::wallet::ConsoleTerminal, Failure> {
    crate::wallet::ConsoleTerminal::open().map_err(terminal_failure)
}

/// The private console of a human interaction. As on Unix, input has no
/// deadline of its own; the wallet unlock keeps its own timer.
#[cfg(windows)]
pub(super) fn human_terminal() -> Result<crate::wallet::ConsoleTerminal, Failure> {
    crate::wallet::ConsoleTerminal::open_interactive().map_err(terminal_failure)
}

fn training_grant(
    data: Option<&Path>,
    request: crate::training::Request,
    json: bool,
) -> Result<ExitCode, Failure> {
    let mut terminal = human_terminal()?;
    let launcher = super::launcher::approved(data)?;
    let root = launcher.root(super::launcher::RootKind::Data)?;
    super::grants::access::prepare(&launcher, &mut terminal)?;
    with_wallet_archive(&launcher, |node, same_archive| {
        approve_training_grant(node, request, root, &mut terminal, same_archive, json)
    })
}

/// A main-key action: signed on the private terminal against the archive,
/// whether or not the node runs (spec 13 §3).
pub(super) fn with_wallet_archive<T>(
    launcher: &Launcher,
    read: impl FnOnce(
        &nacre_order::node::Coordinator<crate::status::Objects>,
        &dyn Fn() -> Result<(), Failure>,
    ) -> Result<T, Failure>,
) -> Result<T, Failure> {
    with_live_archive(launcher, true, read)
}

/// How many times a review reinspects the archive when the running node
/// changed its branch during one inspection.
const PIN_ATTEMPTS: usize = 3;

/// The running node as a human action sees it over its private endpoint.
pub(super) trait RunningNode {
    /// Its head, or `None` when no node answers.
    fn head(&self) -> Result<Option<nacre_order::node::At>, Failure>;
    /// Whether `at` is on the branch it serves now.
    fn serves(&self, at: nacre_order::node::At) -> Result<bool, Failure>;
    /// Whether the chain it serves includes the Tx `id`.
    fn includes(&self, id: nacre_codec::Hash) -> Result<bool, Failure>;
}

/// The running node of `launcher`'s data root, over its private endpoint.
pub(super) fn endpoint(launcher: &Launcher) -> impl RunningNode + '_ {
    Endpoint(launcher)
}

/// The private endpoint of the node that holds the data root's writer lock.
struct Endpoint<'a>(&'a Launcher);

impl RunningNode for Endpoint<'_> {
    fn head(&self) -> Result<Option<nacre_order::node::At>, Failure> {
        use super::{branch, manifest::schema::Code};

        let status = super::daemon::runtime()?.block_on(self.0.running_status())?;
        status
            .map(|status| branch::at(status.get("head").ok_or(Code::Unverified)?))
            .transpose()
            .map_err(Failure::from)
    }

    fn serves(&self, at: nacre_order::node::At) -> Result<bool, Failure> {
        use super::{branch, codec::OperationCodec, grants::Client, manifest::schema::Code};

        let codec = OperationCodec::new("chain/block").map_err(Failure::Interface)?;
        let source = Value::Object([("at".into(), branch::at_value(at))].into());
        let body = codec
            .encode_request(&Value::Object([("source".into(), source)].into()))
            .map_err(|_| Code::Internal)?;
        let read = super::daemon::runtime()?.block_on(async {
            self.0
                .request(&codec, &body, Client::Cli)
                .await?
                .into_data()
        });
        match read {
            Ok(_) => Ok(true),
            Err(failure) if failure.details().1 == Code::WrongBranch => Ok(false),
            Err(failure) => Err(failure),
        }
    }

    fn includes(&self, id: nacre_codec::Hash) -> Result<bool, Failure> {
        use super::{codec::OperationCodec, grants::Client, manifest::schema::Code};

        let codec = OperationCodec::new("chain/tx").map_err(Failure::Interface)?;
        let id = blake3::Hash::from_bytes(id).to_hex().to_string();
        let body = codec
            .encode_request(&Value::Object([("id".into(), Value::String(id))].into()))
            .map_err(|_| Code::Internal)?;
        let read = super::daemon::runtime()?.block_on(async {
            self.0
                .request(&codec, &body, Client::Cli)
                .await?
                .into_data()
        });
        match read {
            Ok(_) => Ok(true),
            Err(failure) if failure.details().1 == Code::NotFound => Ok(false),
            Err(failure) => Err(failure),
        }
    }
}

/// Read the archive for a human action. A stopped node's writer lock is
/// held through the interaction, as before. While the node runs, mining,
/// following, serving and the training producer keep going: the archive is
/// inspected beside the writer, and the review pins the inspected head only
/// while the running node still serves it on its branch. Results reach the
/// running node through its queue.
pub(super) fn with_live_archive<T>(
    launcher: &Launcher,
    writable: bool,
    read: impl FnOnce(
        &nacre_order::node::Coordinator<crate::status::Objects>,
        &dyn Fn() -> Result<(), Failure>,
    ) -> Result<T, Failure>,
) -> Result<T, Failure> {
    open_archive(launcher, writable, Some(&Endpoint(launcher)), read)
}

/// A history choice (a finality conflict, an upgrade rejection) runs only
/// on the stopped node, whose writer lock it holds throughout.
pub(super) fn with_stopped_archive<T>(
    launcher: &Launcher,
    writable: bool,
    read: impl FnOnce(
        &nacre_order::node::Coordinator<crate::status::Objects>,
        &dyn Fn() -> Result<(), Failure>,
    ) -> Result<T, Failure>,
) -> Result<T, Failure> {
    open_archive(launcher, writable, None, read)
}

pub(super) fn open_archive<T>(
    launcher: &Launcher,
    writable: bool,
    running: Option<&dyn RunningNode>,
    read: impl FnOnce(
        &nacre_order::node::Coordinator<crate::status::Objects>,
        &dyn Fn() -> Result<(), Failure>,
    ) -> Result<T, Failure>,
) -> Result<T, Failure> {
    use std::sync::Arc;

    use nacre_order::node::{Coordinator, InspectionReadBudget, Select};

    use super::upgrades::{self, Governance};
    use super::{auth::Auth, daemon::startup_failure, launcher::RootKind, manifest::schema::Code};
    use crate::status::local_definition;

    let root = launcher.root(RootKind::Data)?;
    let path = launcher.data_path();
    // Take the stopped node's writer lock before inspecting a publication,
    // and keep it through the terminal interaction and result delivery. A
    // running node holds it instead; then its endpoint names the head.
    let (_writer, live) = match Auth::lock_data_for_start(root, launcher.config()) {
        Ok(writer) => (Some(writer), None),
        Err(failure) => match running {
            Some(node) if failure.details().1 == Code::Busy && node.head()?.is_some() => {
                (None, Some(node))
            }
            _ => return Err(failure),
        },
    };
    root.check_writer_path(path)
        .map_err(|error| Failure::startup_io(error, Failure::DataRootDenied))?;
    // A store mid-switch is never opened (spec 13 §3.1).
    #[cfg(unix)]
    super::network_switch::held_gate(root)?;
    let chain = root.open_dir("chain").map_err(Failure::input_io)?;
    super::private::check_private_dir(&chain).map_err(Failure::input_io)?;
    let chain_path = path.join("chain");
    // The archive opens on the installed definition that the pinned
    // documents rebuild, whatever its network ID. Signing on a public
    // network stays refused where a wallet key is unlocked.
    let (bundle, table, objects, _) = local_definition(root)?;
    // A running node applied its archived splits when it started.
    if writable && live.is_none() {
        let archived =
            Coordinator::<crate::status::Objects>::archive_rejections(path, bundle.genesis.hash())
                .map_err(startup_failure)?;
        upgrades::startup_splits(archived, Governance::open(root)?.decisions()?, true)?;
    }
    let tokenizer = crate::status::open_tokenizer_dir(root)?;
    let tokenizer =
        nacre_text::Tokenizer::load_files(|file| tokenizer.open_read(file)).map_err(|error| {
            match error {
                nacre_text::Error::Io(error) => Failure::input_io(error),
                _ => Code::Unverified.into(),
            }
        })?;
    let same_archive = || {
        use std::io::ErrorKind;

        root.check_writer_path(path)
            .and_then(|()| chain.check_writer_path(&chain_path))
            .map_err(|error| match error.kind() {
                ErrorKind::PermissionDenied | ErrorKind::NotFound | ErrorKind::NotADirectory => {
                    Code::StaleReference.into()
                }
                _ => Failure::startup_io(error, Code::StaleReference.into()),
            })
    };
    same_archive()?;
    let tokenizer = Arc::new(tokenizer);
    let mut read = Some(read);
    for _ in 0..PIN_ATTEMPTS {
        let before = live.map(RunningNode::head).transpose()?;
        let scratch = InspectionScratch::new(root, launcher.config())?;
        let mut reads = InspectionReadBudget::from_volume(&scratch.0).map_err(startup_failure)?;
        let outcome = Coordinator::inspect(
            (path, &scratch.0),
            &bundle,
            &table,
            Arc::clone(&tokenizer),
            objects.clone(),
            &mut reads,
            |node| {
                if writable {
                    let status = node.upgrade_status().map_err(startup_failure);
                    if let Err(failure) = status.and_then(|status| {
                        upgrades::writable(status.as_ref()).map_err(Failure::from)
                    }) {
                        return Ok(Some(Err(failure)));
                    }
                }
                // The review pins the inspected head only while the
                // running node serves it on its branch. One that changed
                // its branch during the inspection is read again.
                if let Some(running) = live {
                    let pinned = node
                        .read(Select::Head)
                        .map_err(startup_failure)
                        .and_then(|pin| running.serves(pin.at()));
                    match pinned {
                        Ok(true) => {}
                        Ok(false) => {
                            return match running.head() {
                                Ok(after) if Some(after) != before => Ok(None),
                                Ok(_) => Ok(Some(Err(Code::StaleReference.into()))),
                                Err(failure) => Ok(Some(Err(failure))),
                            };
                        }
                        Err(failure) => return Ok(Some(Err(failure))),
                    }
                }
                let Some(read) = read.take() else {
                    return Ok(Some(Err(Code::Internal.into())));
                };
                Ok(Some(read(node, &same_archive)))
            },
        )
        .map_err(startup_failure)?;
        if let Some(result) = outcome {
            return result;
        }
    }
    Err(Code::StaleReference.into())
}

fn approve_training_grant(
    node: &nacre_order::node::Coordinator<crate::status::Objects>,
    request: crate::training::Request,
    root: &super::roots::Root,
    terminal: &mut crate::wallet::ConsoleTerminal,
    same_archive: impl Fn() -> Result<(), Failure>,
    json: bool,
) -> Result<ExitCode, Failure> {
    use nacre_crypto::Net;
    use nacre_ledger::AuthRule;
    use nacre_order::node::Select;

    use super::{daemon::startup_failure, manifest::schema::Code};
    use crate::{failure, training, wallet};

    let at = node.read(Select::Head).map_err(startup_failure)?.at();
    same_archive()?;
    let net = Net::new(at.network, at.fork).map_err(|_| Code::Unverified)?;
    let account = wallet::Account {
        net,
        id: request.author,
    };
    let custody = wallet_custody(root, false)?;
    let locked = wallet::LockedWallet::open_at(&custody, WALLET_FILE).map_err(wallet_failure)?;
    let mut available = wallet_allowance(terminal)?;
    let wire = locked
        .with_training_primary(
            account,
            signing_net(root)?,
            &mut available,
            terminal,
            |primary, terminal| {
                let initial =
                    AuthRule::Single(Box::new(primary.public_key().map_err(wallet_failure)?));
                let review = training::review(node, request, initial, None)?;
                training::issue_with(
                    node,
                    review,
                    None,
                    |review| {
                        same_archive()?;
                        terminal
                            .approve(&review.to_string())
                            .map_err(wallet_failure)?;
                        terminal.check_foreground().map_err(wallet_failure)?;
                        same_archive()
                    },
                    || false,
                    |message| primary.sign(message).map_err(wallet_failure),
                    |_, wire| Ok(wire),
                )
            },
        )
        .map_err(wallet_failure)??;
    terminal.check_foreground().map_err(wallet_failure)?;
    same_archive()?;
    // The signature binds the full holder Key confirmed on the terminal.
    if json {
        let data = super::codec::encode_document(&Value::String(wire), "Wire<Sig>")?;
        let data = std::str::from_utf8(&data).map_err(|_| Code::Internal)?;
        Ok(failure::success_json(data))
    } else {
        Ok(failure::success(&format!("{wire}\n"), false))
    }
}

impl From<crate::training::Error> for Failure {
    fn from(error: crate::training::Error) -> Self {
        use super::{daemon::startup_failure, manifest::schema::Code};
        use crate::training::Error;

        match error {
            Error::Checked(error) => startup_failure(error),
            Error::Measure(error) => Failure::startup_io(
                error,
                Failure::Refused(crate::failure::RefusalReason::MeasurementUnavailable),
            ),
            Error::HostCapacity(
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::ResourceBusy,
            ) => Code::Busy.into(),
            Error::HostCapacity(_) | Error::Capacity { .. } | Error::Bytes { .. } => {
                Code::LimitExceeded.into()
            }
            Error::Scope | Error::Initial => Code::WrongBranch.into(),
            Error::Paid => Code::Unsupported.into(),
            Error::Closed => Code::Expired.into(),
            Error::Changed => Code::StaleReference.into(),
            Error::Cancelled => Code::Cancelled.into(),
            Error::Invalid(_) | Error::Crypto(_) => Code::Unverified.into(),
        }
    }
}

struct InspectionScratch(std::path::PathBuf);

impl InspectionScratch {
    fn new(data: &super::roots::Root, config: &super::roots::Root) -> Result<Self, Failure> {
        use super::{manifest::schema::Code, private, roots::Root};

        let unavailable = |error| Failure::startup_io(error, Code::Unavailable.into());
        #[cfg(unix)]
        let parent = std::env::temp_dir().canonicalize().map_err(unavailable)?;
        // The native spelling: a verbatim canonical path is not an approved
        // root spelling on Windows.
        #[cfg(windows)]
        let parent = std::env::temp_dir();
        Root::check_scratch_parent(&parent, &[data, config]).map_err(unavailable)?;
        let nonce = getrandom::u64().map_err(|error| unavailable(private::random_io(error)))?;
        let name = format!("nacre-training-grant-{nonce:016x}");
        let path = parent.join(&name);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;

            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .map_err(unavailable)?;
        }
        // An owner-only DACL, as for the other private product directories.
        #[cfg(windows)]
        {
            use nacre_host::windows::files::{Directory, Name};

            Directory::open(&parent)
                .and_then(|parent| parent.create_private_child(&Name::text(&name)?))
                .map_err(unavailable)?;
        }
        Ok(Self(path))
    }
}

impl Drop for InspectionScratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn create_mining_key(data: Option<&Path>, json: bool) -> Result<ExitCode, Failure> {
    use std::io;

    #[cfg(unix)]
    use rustix::fs::{self, FlockOperation, Mode, OFlags};

    use super::{launcher::RootKind, manifest::schema::Code, private};
    use crate::{
        failure,
        mining::signer::{IDENTITY, LockedIdentity},
        wallet::{PrivateTerminal, Prompt},
    };

    let launcher = super::launcher::approved(data)?;
    let root = launcher.root(RootKind::Data)?;
    let denied = |error| Failure::startup_io(error, Failure::DataRootDenied);
    private::check_private_dir(root)
        .and_then(|()| root.check_writer_path(launcher.data_path()))
        .map_err(denied)?;
    let mut terminal = human_terminal()?;
    let memory = nacre_host::available_memory().map_err(|error| {
        Failure::startup_io(
            error,
            Failure::Refused(failure::RefusalReason::MeasurementUnavailable),
        )
    })?;
    terminal.reserve_input_memory(usize::try_from(memory).unwrap_or(usize::MAX));
    terminal
        .approve("Create one mining-only identity for this signer directory?")
        .map_err(wallet_failure)?;

    let dir = root.mining_host(true).map_err(denied)?;
    #[cfg(unix)]
    let owner = fs::openat(
        dir.launcher_dir(),
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| denied(error.into()))?;
    #[cfg(unix)]
    fs::flock(&owner, FlockOperation::NonBlockingLockExclusive).map_err(|error| {
        if error == rustix::io::Errno::WOULDBLOCK {
            Code::Busy.into()
        } else {
            denied(error.into())
        }
    })?;
    // The mining host's owner lease, the one the mining runner's publisher
    // holds: one writer of the directory at a time, as the Unix lock.
    #[cfg(windows)]
    let _owner = dir
        .private_directory()
        .and_then(|owner| super::journal::storage::writer(&owner, "miner-owner"))
        .map_err(|error| {
            if error.kind() == io::ErrorKind::WouldBlock {
                Code::Busy.into()
            } else {
                denied(error)
            }
        })?;

    let existing = match private::open(&dir, IDENTITY) {
        Ok(file) => Some(LockedIdentity::read_locked(file).map_err(Failure::input_io)?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(denied(error)),
    };
    let password = terminal
        .secret(Prompt::KeystorePassword)
        .map_err(wallet_failure)?;
    let (identity, seeds) = if let Some(identity) = existing {
        let seeds = identity.seeds(password).map_err(|_| Code::Unverified)?;
        (identity, seeds)
    } else {
        if password.is_empty() {
            return Err(Code::HumanActionRequired.into());
        }
        let identity = LockedIdentity::generate(password).map_err(|_| Code::Internal)?;
        terminal.clear_secret();
        let confirmation = terminal
            .secret(Prompt::KeystorePassword)
            .map_err(wallet_failure)?;
        let seeds = identity.seeds(confirmation).map_err(|_| Code::Unverified)?;
        let mut locked = Vec::new();
        identity.write_locked(&mut locked).map_err(denied)?;
        root.check_writer_path(launcher.data_path())
            .map_err(denied)?;
        #[cfg(unix)]
        private::replace(&dir, IDENTITY, &locked)
            .and_then(|()| dir.launcher_dir().sync_all())
            .and_then(|()| root.launcher_dir().sync_all())
            .map_err(denied)?;
        #[cfg(windows)]
        private::replace_durable(&dir, IDENTITY, &locked)
            .and_then(|()| private::sync(root))
            .map_err(denied)?;
        (identity, seeds)
    };
    terminal.clear_secret();
    // The one opt-in to unattended restarts (spec 09 §4): the seeds go to
    // this host's OS-protected store, bound to this data directory. Any
    // other answer keeps the password path and removes an earlier opt-in.
    if let Ok(store) = nacre_host::custody::system() {
        let data = super::miner::data_identity(launcher.data_path());
        let keep = match terminal.approve(
            "Keep this mining-only key in this machine's protected store, so that restarts \
             of this data directory sign score attestations without the password?",
        ) {
            Ok(()) => true,
            Err(crate::wallet::Error::Cancelled) => false,
            Err(error) => return Err(wallet_failure(error)),
        };
        let kept = if keep {
            super::miner::seal_custody(&dir, store, &data, identity.public_key(), seeds.expose())
        } else {
            super::miner::forget_custody(&dir, store, &data, identity.public_key())
        };
        kept.map_err(|error| Failure::required_io(error, Code::Unavailable))?;
    }
    drop(seeds);
    let key = URL_SAFE_NO_PAD.encode(identity.public_key());
    if json {
        Ok(failure::success_json(failure::JsonString(&key)))
    } else {
        Ok(failure::success(&format!("{key}\n"), false))
    }
}

#[cfg(unix)]
pub(super) fn terminal_failure(error: crate::wallet::Error) -> Failure {
    use rustix::io::Errno;

    use super::manifest::schema::Code;

    if let crate::wallet::Error::TerminalOpen { open, fallback } = error {
        let causes = [open, fallback];
        let descriptor_shortage = causes
            .into_iter()
            .find(|error| matches!(*error, Errno::MFILE | Errno::NFILE));
        let unexpected = || {
            causes.into_iter().find(|error| {
                !matches!(
                    *error,
                    Errno::ACCESS
                        | Errno::PERM
                        | Errno::NOENT
                        | Errno::NXIO
                        | Errno::NODEV
                        | Errno::NOTTY
                        | Errno::BADF
                )
            })
        };
        if let Some(cause) = descriptor_shortage.or_else(unexpected) {
            return Failure::startup_io(cause.into(), Code::Internal.into());
        }
    }
    Code::HumanActionRequired.into()
}

/// Without a private console the interaction needs a human, as on Unix. A
/// descriptor or memory shortage, or an unexpected console error, keeps its
/// native cause.
#[cfg(windows)]
pub(super) fn terminal_failure(error: crate::wallet::Error) -> Failure {
    use super::manifest::schema::Code;

    if let crate::wallet::Error::TerminalOpen { code, kind } = error {
        // Invalid function, file or path not found, access denied, invalid
        // handle, invalid parameter: there is no console to own.
        let no_console = matches!(code, Some(1 | 2 | 3 | 5 | 6 | 87))
            || (code.is_none() && kind == std::io::ErrorKind::NotConnected);
        if !no_console {
            let cause = code.map_or_else(|| kind.into(), std::io::Error::from_raw_os_error);
            return Failure::startup_io(cause, Code::Internal.into());
        }
    }
    Code::HumanActionRequired.into()
}

/// Where `wallet create` puts the new recovery phrase. No machine-readable
/// reply ever carries it: the human CLI shows it once on the private
/// terminal, a JSON caller never sees it, and either may name a new
/// owner-only file under the approved backup directory instead.
enum Recovery<'a> {
    Terminal,
    Withheld,
    File {
        directory: super::roots::Root,
        name: &'a str,
        written: Option<crate::wallet::RecoveryFile>,
    },
}

/// The private terminal with the recovery phrase sent where [`Recovery`]
/// selects. Every other prompt goes to the terminal unchanged.
struct RecoveryTerminal<'a, T> {
    terminal: &'a mut T,
    recovery: Recovery<'a>,
}

impl<T: crate::wallet::PrivateTerminal> crate::wallet::PrivateTerminal for RecoveryTerminal<'_, T> {
    fn show_recovery_phrase(&mut self, phrase: &str) -> Result<(), crate::wallet::Error> {
        match &mut self.recovery {
            Recovery::Terminal => self.terminal.show_recovery_phrase(phrase),
            Recovery::Withheld => Ok(()),
            Recovery::File {
                directory,
                name,
                written,
            } => {
                if written.is_some() {
                    return Err(crate::wallet::Error::Io);
                }
                #[cfg(unix)]
                let destination = directory.launcher_dir();
                #[cfg(windows)]
                let destination = directory.directory();
                *written = Some(crate::wallet::save_recovery_phrase(
                    destination,
                    name,
                    phrase,
                )?);
                Ok(())
            }
        }
    }

    fn secret(&mut self, prompt: crate::wallet::Prompt) -> Result<&str, crate::wallet::Error> {
        self.terminal.secret(prompt)
    }

    fn recovery_phrase(&mut self) -> Result<&str, crate::wallet::Error> {
        self.terminal.recovery_phrase()
    }

    fn warn(&mut self, message: &str) -> Result<(), crate::wallet::Error> {
        self.terminal.warn(message)
    }

    fn repeat_password(&mut self) -> Result<&str, crate::wallet::Error> {
        self.terminal.repeat_password()
    }

    fn clear_secret(&mut self) {
        self.terminal.clear_secret();
    }

    fn confirm_account(
        &mut self,
        account: crate::wallet::Account,
    ) -> Result<(), crate::wallet::Error> {
        self.terminal.confirm_account(account)
    }

    fn cancellation(&self) -> impl Fn() -> bool + 'static {
        self.terminal.cancellation()
    }
}

impl<T> RecoveryTerminal<'_, T> {
    /// Remove a phrase file whose wallet was not created. A file that was
    /// replaced since is left alone.
    fn discard(self) {
        if let Recovery::File {
            directory,
            name,
            written: Some(file),
        } = self.recovery
        {
            #[cfg(unix)]
            let destination = directory.launcher_dir();
            #[cfg(windows)]
            let destination = directory.directory();
            let _ = crate::wallet::discard_recovery_phrase(destination, name, file);
        }
    }
}

fn create_wallet(
    data: Option<&Path>,
    fields: &BTreeMap<String, Value>,
    json: bool,
) -> Result<ExitCode, Failure> {
    use std::ffi::OsStr;

    use nacre_crypto::Net;

    #[cfg(unix)]
    use super::private;
    use super::{launcher::RootKind, manifest::schema::Code};
    use crate::wallet;

    let mut terminal = human_terminal()?;
    let launcher = super::launcher::approved(data)?;
    let root = launcher.root(RootKind::Data)?;
    #[cfg(unix)]
    let private = private::check_directory(root.launcher_dir());
    // The data root's directory is owner-only (the Unix 0700 check).
    #[cfg(windows)]
    let private = root.private_directory().map(drop);
    private
        .and_then(|()| root.check_writer_path(launcher.data_path()))
        .map_err(|error| Failure::startup_io(error, Failure::DataRootDenied))?;
    // Account setup binds to the installed network definition: the genesis
    // that the pinned documents, its parameter table and its pool rebuild,
    // as provisioning checked it against the authenticated genesis ID. It
    // neither selects a checked head nor derives existing signing authority.
    let (bundle, ..) = crate::status::local_definition(root)?;
    let net = Net::new(bundle.genesis.network.id(), 0)
        .map_err(|_| Failure::Interface(Code::Unverified))?;
    let recovery = match fields.get("recovery_file") {
        Some(path) => {
            let path = path.as_str().ok_or(ARGUMENTS)?;
            let (directory, name) = launcher
                .root(RootKind::Backup)?
                .file_target(path)
                .map_err(Failure::input_io)?;
            Recovery::File {
                directory,
                name,
                written: None,
            }
        }
        None if json => Recovery::Withheld,
        None => Recovery::Terminal,
    };
    let mut available = wallet_allowance(&mut terminal)?;
    let custody = wallet_custody(root, true)?;
    let mut output = RecoveryTerminal {
        terminal: &mut terminal,
        recovery,
    };
    let created = wallet::create_at(
        &custody,
        OsStr::new(WALLET_FILE),
        net,
        "",
        &mut available,
        &mut output,
    );
    let account = match created {
        Ok(account) => account,
        Err(error) => {
            output.discard();
            return Err(wallet_failure(error));
        }
    };
    wallet_account_result(account, "", false, json)
}

fn recover_wallet(
    data: Option<&Path>,
    command: &str,
    fields: &BTreeMap<String, Value>,
    json: bool,
) -> Result<ExitCode, Failure> {
    use nacre_crypto::Net;
    use nacre_order::node::Select;

    use super::{daemon::startup_failure, launcher::RootKind, manifest::schema::Code};
    use crate::wallet;

    let restore = command == "wallet restore";
    let mut terminal = human_terminal()?;
    let launcher = super::launcher::approved(data)?;
    let root = launcher.root(RootKind::Data)?;
    let scan = wallet_number(fields, "scan")?.unwrap_or(0);
    let label = fields.get("label").and_then(Value::as_str).unwrap_or("");
    let (account, label, watch_only) = with_wallet_archive(&launcher, |node, same_archive| {
        let head = node.read(Select::Head).map_err(startup_failure)?;
        same_archive()?;
        let at = head.at();
        let net = Net::new(at.network, at.fork).map_err(|_| Code::Unverified)?;
        let custody = wallet_custody(root, restore)?;
        let mut available = wallet_allowance(&mut terminal)?;
        let mut chain = wallet::Chain {
            net,
            used: &mut |id| {
                head.ledger()
                    .ledger()
                    .account(id)
                    .map(|record| record.is_some())
                    .map_err(|_| wallet::Error::ChainLookup)
            },
        };
        let result = if let Some(path) = fields.get("backup").and_then(Value::as_str) {
            #[cfg(unix)]
            let backup = {
                let file = launcher
                    .root(RootKind::Backup)?
                    .open_read(path)
                    .map_err(Failure::input_io)?;
                wallet::LockedWallet::from_file(file).map_err(wallet_failure)?
            };
            // The backup is read through its checked parent directory.
            #[cfg(windows)]
            let backup = {
                let (directory, name) = launcher
                    .root(RootKind::Backup)?
                    .file_target(path)
                    .map_err(Failure::input_io)?;
                wallet::LockedWallet::open_at(directory.directory(), name)
                    .map_err(wallet_failure)?
            };
            wallet::restore_backup(
                (&custody, WALLET_FILE),
                backup,
                &mut chain,
                scan,
                &mut available,
                &mut terminal,
            )
        } else if restore {
            wallet::restore_phrase(
                &custody,
                WALLET_FILE,
                &mut chain,
                scan,
                &mut available,
                &mut terminal,
            )
            .map(|account| (account, String::new(), false))
        } else {
            wallet::add_account(
                &custody,
                WALLET_FILE,
                label,
                &mut chain,
                &mut available,
                &mut terminal,
            )
            .map(|account| (account, label.to_owned(), false))
        }
        .map_err(wallet_failure)?;
        same_archive()?;
        Ok(result)
    })?;
    wallet_account_result(account, &label, watch_only, json)
}

fn wallet_custody_command(
    data: Option<&Path>,
    command: &str,
    fields: &BTreeMap<String, Value>,
    json: bool,
) -> Result<ExitCode, Failure> {
    use std::time::Instant;

    use super::launcher::RootKind;
    use crate::{failure, wallet};

    const UNLOCK_LIMIT: u32 = 300;
    let seconds = wallet_number(fields, "seconds")?;
    if seconds.is_some_and(|seconds| !(1..=UNLOCK_LIMIT).contains(&seconds)) {
        return Err(wallet_failure(wallet::Error::Duration));
    }
    let mut terminal = human_terminal()?;
    let launcher = super::launcher::approved(data)?;
    let source_dir = wallet_custody(launcher.root(RootKind::Data)?, false)?;
    let mut available = wallet_allowance(&mut terminal)?;
    let message = if command == "wallet unlock" {
        let mut limits = wallet::UnlockLimits {
            requested_seconds: seconds.ok_or(ARGUMENTS)?,
            authorized_seconds: UNLOCK_LIMIT,
            available,
        };
        let writer = wallet::lock_writer(&source_dir).map_err(wallet_failure)?;
        let source =
            wallet::LockedWallet::open_at(&source_dir, WALLET_FILE).map_err(wallet_failure)?;
        wallet::unlock_indexed(
            source,
            Some(&source_dir),
            signing_net(launcher.root(RootKind::Data)?)?,
            &mut limits,
            &mut terminal,
            Instant::now,
            |primary, terminal| {
                drop(writer);
                terminal.hold_unlock(primary)
            },
        )
        .map_err(wallet_failure)?;
        "Wallet locked.\n"
    } else {
        let path = fields
            .get("path")
            .and_then(Value::as_str)
            .ok_or(ARGUMENTS)?;
        let account = fields
            .get("account")
            .and_then(Value::as_str)
            .map(|id| {
                blake3::Hash::from_hex(id)
                    .map(|id| *id.as_bytes())
                    .map_err(|_| ARGUMENTS)
            })
            .transpose()?;
        let (directory, name) = launcher
            .root(RootKind::Backup)?
            .file_target(path)
            .map_err(Failure::input_io)?;
        let _writer = wallet::lock_writer(&source_dir).map_err(wallet_failure)?;
        let watches = if account.is_none()
            && wallet::public::has_watch_lists(&source_dir).map_err(wallet_failure)?
        {
            let caller = super::launcher::Launcher::subject_for_start(
                launcher.config(),
                super::grants::Client::Cli,
            )?;
            wallet::public::watched(&source_dir, &caller.principal).map_err(wallet_failure)?
        } else {
            wallet::public::WatchList::default()
        };
        let source =
            wallet::LockedWallet::open_at(&source_dir, WALLET_FILE).map_err(wallet_failure)?;
        #[cfg(unix)]
        let destination = directory.launcher_dir();
        #[cfg(windows)]
        let destination = directory.directory();
        wallet::backup(
            source,
            (destination, name),
            account,
            &watches,
            &mut available,
            &mut terminal,
        )
        .map_err(wallet_failure)?;
        "Encrypted wallet file saved.\n"
    };
    Ok(if json {
        failure::success_json(WALLET_ACK)
    } else {
        failure::success(message, false)
    })
}

const WALLET_ACK: &str = r#"{"accepted":true}"#;

fn wallet_number(fields: &BTreeMap<String, Value>, key: &str) -> Result<Option<u32>, Failure> {
    fields
        .get(key)
        .map(|value| match value {
            Value::Integer(value) => u32::try_from(*value).map_err(|_| ARGUMENTS),
            _ => Err(ARGUMENTS),
        })
        .transpose()
}

fn wallet_account_result(
    account: crate::wallet::Account,
    label: &str,
    watch_only: bool,
    json: bool,
) -> Result<ExitCode, Failure> {
    use super::manifest::schema::Code;
    use crate::{failure, wallet};

    if json {
        let data = wallet_account_document(account, label, watch_only)?;
        let data = std::str::from_utf8(&data).map_err(|_| Failure::Interface(Code::Internal))?;
        Ok(failure::success_json(data))
    } else {
        let address = wallet::public_address(account).map_err(wallet_failure)?;
        Ok(failure::success(&format!("{address}\n"), false))
    }
}

fn wallet_account_document(
    account: crate::wallet::Account,
    label: &str,
    watch_only: bool,
) -> Result<Vec<u8>, Failure> {
    let address = crate::wallet::public_address(account).map_err(wallet_failure)?;
    let result = Value::Object(BTreeMap::from([
        (
            "account".into(),
            Value::String(blake3::Hash::from_bytes(account.id).to_hex().to_string()),
        ),
        ("label".into(), Value::String(label.into())),
        ("watch_only".into(), Value::Bool(watch_only)),
        ("address".into(), Value::String(address)),
    ]));
    super::codec::encode_document(&result, "Account").map_err(Failure::Interface)
}

pub(super) use crate::wallet::public::WALLET_FILE;

/// The signing network of a home: its installed, authenticated definition,
/// as the node rebuilds it at start. A home without one cannot sign.
pub(super) fn signing_net(
    root: &super::roots::Root,
) -> Result<crate::wallet::InstalledNet, Failure> {
    let installed = crate::status::local_installed(root)?;
    Ok(crate::wallet::InstalledNet::new(
        installed.bundle.genesis.network.id(),
        installed.founding(),
    ))
}

#[cfg(unix)]
pub(super) fn wallet_custody(
    root: &super::roots::Root,
    create: bool,
) -> Result<std::fs::File, Failure> {
    use std::{fs::File, io};

    use rustix::fs::{self, Mode, OFlags};

    use super::{manifest::schema::Code, private};

    let directory = root.launcher_dir();
    let open = || {
        if create {
            match fs::mkdirat(directory, "keys", Mode::RWXU) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(error) => return Err(io::Error::from(error)),
            }
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let custody = File::from(fs::openat(directory, "keys", flags, Mode::empty())?);
        private::check_directory(&custody)?;
        if create {
            directory.sync_all()?;
        }
        Ok(custody)
    };
    open().map_err(|error| {
        if !create && error.kind() == io::ErrorKind::NotFound {
            Failure::input_io(error)
        } else {
            Failure::startup_io(error, Code::PermissionDenied.into())
        }
    })
}

/// The data root's private `keys` custody directory.
#[cfg(windows)]
pub(super) fn wallet_custody(
    root: &super::roots::Root,
    create: bool,
) -> Result<crate::wallet::CustodyDir, Failure> {
    use super::manifest::schema::Code;

    root.storage_root("keys", create)
        .and_then(|custody| custody.private_directory())
        .map_err(|error| {
            if !create && error.kind() == std::io::ErrorKind::NotFound {
                Failure::input_io(error)
            } else {
                Failure::startup_io(error, Code::PermissionDenied.into())
            }
        })
}

pub(super) fn wallet_allowance(
    terminal: &mut crate::wallet::ConsoleTerminal,
) -> Result<crate::wallet::Available, Failure> {
    let memory = nacre_host::available_memory().map_err(|error| {
        Failure::startup_io(
            error,
            Failure::Refused(crate::failure::RefusalReason::MeasurementUnavailable),
        )
    })?;
    Ok(crate::wallet::Available {
        memory_bytes: terminal.reserve_input_memory(usize::try_from(memory).unwrap_or(usize::MAX)),
        disk_bytes: usize::MAX,
        disk_inodes: u64::MAX,
        work: memory,
        #[cfg(windows)]
        recovery: Vec::new(),
    })
}

pub(super) fn wallet_failure(error: crate::wallet::Error) -> Failure {
    use super::manifest::schema::Code;
    use crate::wallet::Error;

    Failure::Interface(match error {
        Error::Cancelled => Code::Cancelled,
        Error::WrongAccount | Error::WrongNet => Code::WrongBranch,
        Error::AccountExists | Error::Busy => Code::Busy,
        Error::Disk => return Failure::StorageShort,
        Error::Memory | Error::Work | Error::Duration | Error::Gap | Error::IndexExhausted => {
            Code::LimitExceeded
        }
        Error::PasswordRequired | Error::PassphraseRequired => Code::HumanActionRequired,
        Error::Expired => Code::Expired,
        Error::UnsupportedDescriptor | Error::WatchOnly => Code::Unsupported,
        Error::NativeIo { code, kind } => {
            let cause = code.map_or_else(|| kind.into(), std::io::Error::from_raw_os_error);
            return Failure::required_io(cause, Code::Internal);
        }
        Error::Io | Error::Crypto => Code::Internal,
        _ => Code::Unverified,
    })
}

#[cfg(all(test, unix))]
#[test]
fn terminal_descriptor_shortage_uses_the_file_limit_remedy() {
    use crate::{failure::RefusalReason, wallet::Error};
    use rustix::io::Errno;

    use super::manifest::schema::Code;

    for (open, fallback) in [(Errno::NFILE, Errno::NOTTY), (Errno::NXIO, Errno::MFILE)] {
        let refusal = terminal_failure(Error::TerminalOpen { open, fallback });
        let reason = RefusalReason::DescriptorShortage;
        let (message, hint) = reason.text();
        assert_eq!(refusal.reason(), Some(reason));
        assert_eq!(refusal.details(), (3, Code::LimitExceeded, message, hint));
    }
    let no_tty = terminal_failure(Error::TerminalOpen {
        open: Errno::NXIO,
        fallback: Errno::NOTTY,
    });
    assert_eq!(no_tty.details().1, Code::HumanActionRequired);
}

#[cfg(all(test, windows))]
#[test]
fn windows_terminal_descriptor_shortage_uses_the_file_limit_remedy() {
    use crate::{failure::RefusalReason, wallet::Error};

    use super::manifest::schema::Code;

    let open = |code: i32| Error::TerminalOpen {
        code: Some(code),
        kind: std::io::Error::from_raw_os_error(code).kind(),
    };
    // ERROR_TOO_MANY_OPEN_FILES
    let refusal = terminal_failure(open(4));
    let reason = RefusalReason::DescriptorShortage;
    let (message, hint) = reason.text();
    assert_eq!(refusal.reason(), Some(reason));
    assert_eq!(refusal.details(), (3, Code::LimitExceeded, message, hint));
    // No console: redirected or detached input, or an inaccessible device.
    for code in [5, 6] {
        assert_eq!(
            terminal_failure(open(code)).details().1,
            Code::HumanActionRequired
        );
    }
    let detached = Error::TerminalOpen {
        code: None,
        kind: std::io::ErrorKind::NotConnected,
    };
    assert_eq!(
        terminal_failure(detached).details().1,
        Code::HumanActionRequired
    );
    // ERROR_IO_DEVICE is unexpected and keeps its native cause.
    assert_eq!(terminal_failure(open(1117)).details().1, Code::Internal);
}

#[cfg(all(test, unix))]
#[test]
fn wallet_storage_shortage_uses_the_disk_remedy() {
    use crate::{failure::RefusalReason, wallet::Error};
    use rustix::io::Errno;

    use super::manifest::schema::Code;

    let code = Errno::NOSPC.raw_os_error();
    let reason = RefusalReason::StorageShort;
    let (message, hint) = reason.text();
    for error in [
        Error::NativeIo {
            code: Some(code),
            kind: std::io::ErrorKind::StorageFull,
        },
        Error::Disk,
    ] {
        let refusal = wallet_failure(error);
        assert_eq!(refusal.reason(), Some(reason));
        assert_eq!(refusal.details(), (3, Code::LimitExceeded, message, hint));
    }
}

pub(crate) fn run(args: &[OsString], json: bool) -> ExitCode {
    Invocation::parse(args)
        .and_then(|invocation| {
            let mut session = None;
            invocation.execute(json, |data, codec, body| {
                request_daemon(&mut session, data, codec, body)
            })
        })
        .unwrap_or_else(|failure| failure.report(json))
}

#[cfg(all(test, unix))]
pub(super) fn invoke_test(
    args: &[&str],
    request: impl FnMut(
        Option<&Path>,
        &OperationCodec,
        &[u8],
    ) -> Result<super::client::Response, Failure>,
) -> Result<ExitCode, Failure> {
    let args: Vec<_> = args.iter().map(OsString::from).collect();
    Invocation::parse(&args)?.execute(true, request)
}

fn request_daemon(
    session: &mut Option<(tokio::runtime::Runtime, Launcher)>,
    data: Option<&Path>,
    codec: &OperationCodec,
    body: &[u8],
) -> Result<super::client::Response, Failure> {
    if session.is_none() {
        *session = Some((daemon_runtime()?, super::launcher::approved(data)?));
    }
    let (runtime, launcher) = session.as_ref().expect("initialized CLI session");
    runtime.block_on(launcher.request(codec, body, super::grants::Client::Cli))
}

pub(super) fn daemon_runtime() -> Result<tokio::runtime::Runtime, Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|error| Failure::required_io(error, super::manifest::schema::Code::Unavailable))
}

pub(crate) fn is_mcp(args: &[OsString]) -> bool {
    let mut args = args.iter();
    while let Some(word) = args.next() {
        if word != "--data" {
            return word == "mcp";
        }
        args.next();
    }
    false
}

fn parse_fields<'a>(
    declared: impl Iterator<Item = &'a Field>,
    operands: &[&str],
    args: &[&str],
) -> Result<BTreeMap<String, Value>, Failure> {
    let declared: Vec<_> = declared.map(|field| (field.cli_flag(), field)).collect();
    let mut operands = operands.iter();
    let mut args = args.iter().copied().peekable();
    let mut values = BTreeMap::new();
    while let Some(arg) = args.next() {
        let (field, raw, json_string) = if arg.starts_with("--") {
            let (flag, attached) = arg
                .split_once('=')
                .map_or((arg, None), |(flag, value)| (flag, Some(value)));
            let json_flag = attached.and_then(|_| flag.strip_suffix(':'));
            let flag = json_flag.unwrap_or(flag);
            let (_, field) = declared
                .iter()
                .find(|(name, _)| name == flag)
                .or_else(|| {
                    if flag == "--at" {
                        declared
                            .iter()
                            .find(|(_, field)| field.name == "source" && field.schema == "Select")
                    } else {
                        None
                    }
                })
                .ok_or(ARGUMENTS)?;
            let raw = attached
                .or_else(|| match args.peek().copied() {
                    Some("true" | "false") if matches!(field.schema, "B" | "true") => args.next(),
                    _ if matches!(field.schema, "B" | "true") => Some("true"),
                    Some(value) if !value.starts_with("--") => args.next(),
                    _ => None,
                })
                .ok_or(ARGUMENTS)?;
            (*field, raw, json_flag.is_some())
        } else {
            let name = operands.next().ok_or(ARGUMENTS)?;
            let (_, field) = declared
                .iter()
                .find(|(_, field)| field.name == *name)
                .ok_or(ARGUMENTS)?;
            (*field, arg, false)
        };
        if values.contains_key(field.name) {
            return Err(ARGUMENTS);
        }
        let value = match (json_string, field.schema) {
            (true, shape) if matches!(shape, "Text" | "Label") || shape.starts_with("Text<") => {
                decode_document(raw.as_bytes(), shape).map_err(|code| field_error(shape, code))?
            }
            (true, _) => return Err(ARGUMENTS),
            (false, _) => field_value(field.schema, raw)?,
        };
        values.insert(field.name.into(), value);
    }
    if declared
        .iter()
        .any(|(_, field)| field.required && !values.contains_key(field.name))
    {
        return Err(ARGUMENTS);
    }
    Ok(values)
}

fn export_fields(row: &Operation, args: &[&str]) -> Result<BTreeMap<String, Value>, Failure> {
    use nacre_codec::{BoundedString, Encode};
    use nacre_export::Slice;

    if args
        .iter()
        .any(|arg| *arg == "--export" || arg.starts_with("--export="))
    {
        return parse_fields(row.fields(), &[], args);
    }
    const FLAGS: &[Field] = &[
        Field {
            name: "source",
            schema: "Select",
            required: false,
        },
        Field {
            name: "format",
            schema: "Label",
            required: false,
        },
        Field {
            name: "fit",
            schema: "Text",
            required: false,
        },
        Field {
            name: "experts",
            schema: "U",
            required: false,
        },
        Field {
            name: "domain",
            schema: "Label",
            required: false,
        },
        Field {
            name: "score",
            schema: "B",
            required: false,
        },
        Field {
            name: "path",
            schema: "Text",
            required: false,
        },
    ];
    let mut flags = parse_fields(FLAGS.iter(), &[], args)?;
    let slice = match (
        flags.remove("fit"),
        flags.remove("experts"),
        flags.remove("domain"),
    ) {
        (None, None, None) => Slice::Full,
        (Some(fit), None, None) => Slice::Fit {
            bytes: fit_bytes(fit.as_str().ok_or(ARGUMENTS)?)?,
        },
        (None, Some(experts), None) => Slice::Experts {
            count: experts.as_u32().filter(|n| *n >= 8).ok_or(ARGUMENTS)?,
        },
        (None, None, Some(Value::String(name))) if !name.is_empty() => Slice::Domain {
            name: BoundedString::new(name).map_err(|_| ARGUMENTS)?,
        },
        _ => return Err(ARGUMENTS),
    };
    let codec = flags
        .remove("format")
        .unwrap_or_else(|| Value::String("safetensors".into()));
    match codec.as_str() {
        Some("safetensors") => {}
        Some("fp8" | "gguf") => return Err(Failure::Unsupported),
        _ => return Err(ARGUMENTS),
    }
    let path = match flags.remove("path") {
        Some(path) if path.as_str().is_some_and(|path| !path.is_empty()) => path,
        _ if row.name == "model/slices-preview" => Value::String(String::new()),
        _ => return Err(ARGUMENTS),
    };
    let source = flags.remove("source").map_or_else(|| select("head"), Ok)?;
    let settings = Value::Object(BTreeMap::from([
        ("type".into(), Value::String("Settings".into())),
        ("bytes".into(), Value::String("0".into())),
        (
            "id".into(),
            Value::String(
                blake3::Hash::from_bytes(super::codec::api_hasher("Settings").finalize())
                    .to_hex()
                    .to_string(),
            ),
        ),
    ]));
    let export = Value::Object(BTreeMap::from([
        ("source".into(), source),
        ("codec".into(), codec),
        ("settings".into(), settings),
        (
            "slice".into(),
            Value::String(URL_SAFE_NO_PAD.encode(slice.encode_to_vec())),
        ),
        (
            "score".into(),
            flags.remove("score").unwrap_or(Value::Bool(false)),
        ),
        ("path".into(), path),
    ]));
    Ok(BTreeMap::from([("export".into(), export)]))
}

fn fit_bytes(raw: &str) -> Result<u64, Failure> {
    let (whole, fraction) = raw.split_once('.').unwrap_or((raw, ""));
    if whole.is_empty()
        || !whole.bytes().all(|byte| byte.is_ascii_digit())
        || !fraction.bytes().all(|byte| byte.is_ascii_digit())
        || (raw.contains('.') && fraction.is_empty())
    {
        return Err(ARGUMENTS);
    }
    let fraction = fraction.trim_end_matches('0');
    if fraction.len() > 9 {
        return Err(ARGUMENTS);
    }
    let whole = whole.parse::<u64>().map_err(|_| ARGUMENTS)?;
    let mut decimal = 0u64;
    for digit in fraction.bytes() {
        decimal = decimal * 10 + u64::from(digit - b'0');
    }
    whole
        .checked_mul(1_000_000_000)
        .and_then(|bytes| bytes.checked_add(decimal * 10u64.pow(9 - fraction.len() as u32)))
        .filter(|&bytes| bytes != 0)
        .ok_or(ARGUMENTS)
}

fn field_value(shape: &str, raw: &str) -> Result<Value, Failure> {
    if shape == "Select" {
        return select(raw);
    }
    let base = shape.strip_suffix("|null").unwrap_or(shape);
    let scalar = matches!(base, "H" | "N" | "A" | "i128" | "Label" | "Text")
        || base.starts_with("Text<")
        || base.starts_with("Wire<")
        || base.starts_with("bytes<");
    let quoted;
    let input = if scalar && !(raw == "null" && shape != base) {
        quoted = format!("{}", crate::failure::JsonString(raw));
        quoted.as_bytes()
    } else {
        raw.as_bytes()
    };
    decode_document(input, shape).map_err(|code| field_error(shape, code))
}

fn field_error(shape: &str, code: Code) -> Failure {
    if shape.starts_with("Text<") && code == Code::TooLarge {
        Failure::Interface(code)
    } else {
        ARGUMENTS
    }
}

fn select(raw: &str) -> Result<Value, Failure> {
    let (key, value) = match raw {
        "head" => ("head", Value::Bool(true)),
        _ if !raw.is_empty() && raw.bytes().all(|byte| byte.is_ascii_digit()) => {
            ("height", field_value("N", raw)?)
        }
        _ => {
            if let Ok(value) = decode_document(raw.as_bytes(), "Select") {
                return Ok(value);
            }
            let at = decode_document(raw.as_bytes(), "At").map_err(|_| ARGUMENTS)?;
            ("at", at)
        }
    };
    Ok(Value::Object(BTreeMap::from([(key.into(), value)])))
}

fn node_start_options(
    fields: &[Field],
    args: &[&str],
    env: impl FnMut(&str) -> Option<OsString>,
) -> Result<BTreeMap<String, Value>, Failure> {
    // The --openai-port flag is a CLI-only start option, outside the manifest.
    let (args, openai) =
        super::openai::cli::take_port(args, || std::env::var_os("NACRE_OPENAI_PORT"))?;
    // The stable wait of every chat entry is another CLI-only start option.
    let (args, wait) =
        super::openai::cli::take_wait(&args, || std::env::var_os("NACRE_STABLE_WAIT"))?;
    let mut values = parse_fields(fields.iter(), &[], &args).map_err(|_| START_OPTIONS)?;
    apply_node_start_options(&mut values, env)?;
    if let Some(port) = openai {
        values.insert(
            super::openai::PORT_FIELD.into(),
            Value::Integer(port.into()),
        );
    }
    if let Some(wait) = wait {
        values.insert(
            super::openai::WAIT_FIELD.into(),
            Value::String(wait.blocks().to_string()),
        );
    }
    Ok(values)
}

pub(super) const NODE_KINDS: &[&str] = &["full", "serving", "archive", "light", "sampler"];
pub(super) const NODE_CHECKS: &[&str] = &["sample", "all"];
pub(super) const NODE_KINDS_WITHOUT_CHECK: &[&str] = &["light", "sampler"];

pub(super) fn apply_node_start_options(
    values: &mut BTreeMap<String, Value>,
    mut env: impl FnMut(&str) -> Option<OsString>,
) -> Result<(), Failure> {
    let kind = values.get("kind").and_then(Value::as_str);
    let check = values.get("check").and_then(Value::as_str);
    if kind.is_some_and(|kind| !NODE_KINDS.contains(&kind))
        || check.is_some_and(|check| !NODE_CHECKS.contains(&check))
    {
        return Err(START_OPTIONS);
    }
    if check.is_some() && kind.is_some_and(|kind| NODE_KINDS_WITHOUT_CHECK.contains(&kind)) {
        return Err(Failure::Usage(
            "The selected node kind does not accept a check option.",
        ));
    }
    if !values.contains_key("home_router")
        && env("NACRE_HOME_ROUTER")
            .or_else(|| env("TRAC_HOME_ROUTER"))
            .is_some_and(|value| value == "1" || value == "true")
    {
        values.insert("home_router".into(), Value::Bool(true));
    }
    Ok(())
}

#[path = "cli/grant.rs"]
mod grant;

#[cfg(test)]
mod tests;
