//! Approval policy owned by the trusted local CLI.

use std::{ffi::OsStr, path::Path};

use crate::failure::Failure;

mod approvals;
pub(super) use approvals::{confirm, identity as root_identity};

#[cfg(windows)]
use nacre_host::windows::pipe::ApiClient as PrivateStream;
#[cfg(unix)]
use tokio::net::UnixStream as PrivateStream;

use {
    super::{
        client::{Client, Response},
        codec::{ControlCodec, OperationCodec, Value},
        connection, grants,
        manifest::{
            entries::CONTROLS,
            schema::{Code, SESSION_SECONDS, TEXT_BYTES},
        },
        private,
        roots::Root,
    },
    std::{collections::BTreeMap, io::ErrorKind, path::PathBuf, sync::Arc},
    tokio::sync::Mutex,
};

type AttachmentLocks = Mutex<BTreeMap<&'static str, Arc<Mutex<()>>>>;

#[derive(Clone, Copy)]
pub(crate) enum RootKind {
    Data,
    Import,
    Export,
    Backup,
}

impl RootKind {
    fn field(self) -> &'static str {
        match self {
            Self::Data => "data",
            Self::Import => "import",
            Self::Export => "export",
            Self::Backup => "backup",
        }
    }
}

pub(crate) fn approve_dir(flag: &OsStr, path: &Path) -> Result<String, Failure> {
    let path = path
        .to_str()
        .filter(|text| path.is_absolute() && text.len() <= TEXT_BYTES)
        .ok_or(Failure::Usage("Expected an absolute UTF-8 directory path."))?;
    let kind = match flag.to_str() {
        Some("--data") => RootKind::Data,
        Some("--import") => RootKind::Import,
        Some("--export") => RootKind::Export,
        Some("--backup") => RootKind::Backup,
        _ => return Err(Failure::Usage("Expected a directory role.")),
    };
    let result = approvals::confirm_and_save(kind, path);
    #[cfg(windows)]
    let result = result.map_err(|failure| match failure {
        Failure::Interface(Code::PermissionDenied) => Failure::ApprovalDenied,
        other => other,
    });
    result?;
    Ok("Directory approved.\n".into())
}

/// A launcher keeps its checked root descriptors for its lifetime. Changes to
/// the approvals file apply when building a new launcher. The launcher and
/// its handles stay local to the invoking client.
/// A model transfer keeps its handle for the whole session. Model
/// installation is a Unix host.
#[cfg(unix)]
fn long_session(operation: &str) -> bool {
    use super::source::install;

    // A trial dry run scores the whole draw before it finishes.
    matches!(
        operation,
        install::PULL
            | install::UPDATE
            | install::VERIFY
            | install::CHECK_TRIAL
            | install::follow::OPERATION
    )
}

#[cfg(windows)]
fn long_session(_operation: &str) -> bool {
    false
}

pub(crate) struct Launcher {
    roots: [Option<Root>; 4],
    config: Root,
    data_path: PathBuf,
    // Read only by the checked-node export owner.
    export_path: Option<PathBuf>,
    status_handles: Mutex<BTreeMap<&'static str, (grants::Subject, Client)>>,
    attachment_locks: AttachmentLocks,
    #[cfg(all(test, unix))]
    test_streams: Option<std::sync::Mutex<std::collections::VecDeque<PrivateStream>>>,
}

impl Launcher {
    pub(crate) fn for_data(selected: &Path) -> Result<Self, Failure> {
        open_approvals(Some(selected))
    }

    #[cfg(test)]
    pub(super) fn from_config(config: &Root, selected: &Path) -> Result<Self, Failure> {
        Self::select(config, Some(selected))
    }

    fn select(config: &Root, selected: Option<&Path>) -> Result<Self, Failure> {
        let approvals = approvals::load(config).map_err(|error| approval_error(selected, error))?;
        let data = approvals
            .get(RootKind::Data.field())
            .and_then(super::codec::Value::as_str)
            .map(Path::new)
            .ok_or_else(|| missing_approval(selected))?;
        if selected.is_some_and(|path| path.as_os_str() != data.as_os_str()) {
            return Err(Failure::DataRootDenied);
        }
        let roots = approvals::bind(config, &approvals).map_err(bind_error)?;
        Ok(Self {
            roots,
            config: config.clone(),
            data_path: data.into(),
            export_path: approvals
                .get(RootKind::Export.field())
                .and_then(super::codec::Value::as_str)
                .map(PathBuf::from),
            status_handles: Default::default(),
            attachment_locks: Default::default(),
            #[cfg(all(test, unix))]
            test_streams: None,
        })
    }

    #[allow(dead_code)]
    pub(crate) fn start_auth(
        &self,
        active_net: nacre_crypto::Net,
    ) -> Result<super::auth::Auth, super::manifest::schema::Code> {
        let data = self.roots[RootKind::Data as usize]
            .as_ref()
            .ok_or(super::manifest::schema::Code::PermissionDenied)?;
        super::auth::Auth::start(data, self.config.clone(), active_net)
    }

    pub(super) fn data_path(&self) -> &Path {
        &self.data_path
    }

    pub(super) fn export_root(&self) -> Option<(&Root, &Path)> {
        self.root(RootKind::Export)
            .ok()
            .zip(self.export_path.as_deref())
    }

    pub(super) fn config(&self) -> &Root {
        &self.config
    }

    pub(super) fn check_install(&self) -> Result<(), Failure> {
        approvals::check_install(
            self.config(),
            self.root(RootKind::Data)?,
            self.data_path(),
            self.root(RootKind::Import)?,
        )
        .map_err(|error| Failure::startup_io(error, Failure::DataRootDenied))
    }

    #[cfg(test)]
    pub(super) fn bootstrap_token(&self) -> Result<String, Code> {
        let data = self.roots[RootKind::Data as usize]
            .as_ref()
            .ok_or(super::manifest::schema::Code::PermissionDenied)?;
        super::auth::Auth::read_bootstrap(data)
    }

    pub(super) fn subject(config: &Root, client: grants::Client) -> Result<grants::Subject, Code> {
        Self::subject_for_start(config, client).map_err(Failure::request_code)
    }

    pub(super) fn subject_for_start(
        config: &Root,
        client: grants::Client,
    ) -> Result<grants::Subject, Failure> {
        #[cfg(windows)]
        return grants::launcher_subject(config, client);
        #[cfg(unix)]
        {
            let raw = match private::read_config(config, &format!("{}.json", client.as_str()), 4096)
            {
                Ok(raw) => raw,
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    return grants::select_subject(config, client);
                }
                Err(error) => {
                    return Err(Failure::startup_io(error, Code::PermissionDenied.into()));
                }
            };
            let Value::Object(mut fields) =
                super::codec::decode_document(&raw, "{version:U,principal:Label,network:U,fork:U}")
                    .map_err(|_| Code::PermissionDenied)?
            else {
                return Err(Code::Internal.into());
            };
            if fields.get("version") != Some(&Value::Integer(1)) {
                return Err(Code::PermissionDenied.into());
            }
            fields.insert("client".into(), Value::String(client.as_str().into()));
            grants::Subject::decode(&Value::Object(fields))
                .map_err(|_| Code::PermissionDenied.into())
        }
    }

    async fn attach_subject<'a>(
        &self,
        stream: PrivateStream,
        operations: impl IntoIterator<Item = &'a str>,
        subject: &grants::Subject,
    ) -> Result<Client, Failure> {
        // The daemon checks its trusted peer binding and active domain
        // against the host-selected subject on each attach.
        let operations: Vec<&str> = operations.into_iter().collect();
        let seconds = if operations.iter().copied().any(long_session) {
            SESSION_SECONDS as i64
        } else if operations
            .iter()
            .any(|name| super::http::work_filing(name).is_some())
        {
            300
        } else {
            60
        };
        self.attach_seconds(stream, operations, seconds, subject)
            .await
    }

    async fn attach_seconds(
        &self,
        stream: PrivateStream,
        operations: Vec<&str>,
        seconds: i64,
        subject: &grants::Subject,
    ) -> Result<Client, Failure> {
        let fields = BTreeMap::from([
            ("principal".into(), Value::String(subject.principal.clone())),
            (
                "network".into(),
                Value::Integer(subject.net.network_id().into()),
            ),
            ("fork".into(), Value::Integer(subject.net.fork_id().into())),
            (
                "client".into(),
                Value::String(subject.client.as_str().into()),
            ),
            (
                "operations".into(),
                Value::Array(
                    operations
                        .into_iter()
                        .map(|name| Value::String(name.into()))
                        .collect(),
                ),
            ),
            ("seconds".into(), Value::Integer(seconds)),
        ]);
        let control = &CONTROLS[0];
        let codec = ControlCodec(control);
        let body = codec
            .encode_request(&Value::Object(fields))
            .map_err(Failure::Interface)?;
        let bootstrap = super::auth::Auth::read_bootstrap_for_request(self.root(RootKind::Data)?)?;
        let reply = connection::exchange(stream, control.path, &bootstrap, &body).await?;
        let response = Response::decode(reply, |raw| codec.decode_response(raw))?;
        let handle = response.into_data()?;
        let handle = handle
            .get("handle")
            .and_then(Value::as_str)
            .ok_or(Failure::Interface(Code::Internal))?;
        if handle == bootstrap {
            return Err(Failure::Interface(Code::Internal));
        }
        Client::new(handle)
    }

    #[cfg(all(test, unix))]
    async fn attach(
        &self,
        stream: PrivateStream,
        operation: &str,
        client: grants::Client,
    ) -> Result<Client, Failure> {
        let subject = Self::subject_for_start(&self.config, client)?;
        self.attach_subject(stream, [operation], &subject).await
    }

    /// One browser link. The attachment carries every operation the host
    /// approved for the dashboard and bounds the browser session.
    pub(super) async fn dashboard_ticket(&self) -> Result<serde_json::Value, Failure> {
        let denied = |failure: Failure| {
            if failure.details().1 != Code::PermissionDenied {
                return failure;
            }
            Failure::StatusRead {
                code: Code::PermissionDenied,
                message: "The dashboard is not approved for this node.",
                hint: "Run nacre wallet training-access in a private terminal and reopen the dashboard. With several grants in grants.json, select the dashboard subject in dashboard.json.".into(),
            }
        };
        // A ticket request during a network switch shows its message.
        let stream = match self.connect().await {
            Err(Failure::DaemonUnavailable) => return Err(self.absent_listener(false)),
            result => result?,
        };
        let subject =
            Self::subject_for_start(&self.config, grants::Client::Dashboard).map_err(denied)?;
        let scope = grants::approved_scope(&self.config, &subject).map_err(denied)?;
        let data = self.root(RootKind::Data)?;
        let port = private::read(data, "api.port", 5)
            .map_err(|error| Failure::required_io(error, Code::Unavailable))?;
        let port = std::str::from_utf8(&port)
            .ok()
            .and_then(|port| port.parse::<u16>().ok())
            .filter(|&port| port != 0)
            .ok_or(Code::Unverified)?;
        let origin = format!("http://127.0.0.1:{port}");
        let client = self
            .attach_seconds(
                stream,
                scope.names().collect(),
                SESSION_SECONDS as i64,
                &subject,
            )
            .await?;
        let request = super::daemon::object([("origin", Value::String(origin.clone()))]);
        let codec = super::http::control_codec(super::http::TICKET)?;
        let ticket = client
            .control(self.connect().await?, codec, &request)
            .await?;
        let secret = grants::text(&ticket, "ticket")?;
        grants::fingerprint(secret).map_err(|_| Code::Internal)?;
        let expires_ms = grants::text(&ticket, "expires_ms")?
            .parse::<u64>()
            .map_err(|_| Code::Internal)?;
        let remaining = expires_ms.saturating_sub(super::auth::unix_ms()?);
        if remaining == 0 {
            return Err(Code::Expired.into());
        }
        Ok(serde_json::json!({
            "url": format!("{origin}/#ticket={secret}"),
            "expiresIn": remaining.div_ceil(1000),
        }))
    }

    pub(super) async fn review(
        &self,
        codec: &OperationCodec,
        body: &[u8],
        client: grants::Client,
    ) -> Result<super::auth::decision::Review, Failure> {
        let subject = Self::subject_for_start(&self.config, client)?;
        let scoped = self
            .attach_subject(self.connect().await?, [codec.operation().name], &subject)
            .await?;
        let bootstrap = super::auth::Auth::read_bootstrap_for_request(self.root(RootKind::Data)?)?;
        scoped
            .review(self.connect().await?, codec, body, &bootstrap)
            .await
    }

    pub(super) async fn agent_reads(&self) -> Result<super::agent_reads::AgentReads, Failure> {
        let stream = self.connect().await?;
        let bootstrap = super::auth::Auth::read_bootstrap_for_request(self.root(RootKind::Data)?)?;
        let reply =
            connection::exchange(stream, super::agent_reads::ACTIVE_PATH, &bootstrap, b"{}")
                .await?;
        if reply.status != super::http::status(None) {
            return Err(Code::Unavailable.into());
        }
        super::agent_reads::parse(&reply.body)
    }

    pub(super) async fn request_mcp_with_header(
        &self,
        codec: &OperationCodec,
        body: &[u8],
        header: super::auth::decision::Header<'_>,
    ) -> Result<Response, Failure> {
        let subject = Self::subject_for_start(&self.config, grants::Client::Mcp)?;
        let scoped = self
            .attach_subject(self.connect().await?, [codec.operation().name], &subject)
            .await?;
        // A request carrying a decision is one attempt, including if its
        // reply is lost. Status handle recovery never replays it.
        scoped
            .request_with_header(self.connect().await?, codec, body, header)
            .await
    }

    pub(super) async fn request(
        &self,
        codec: &OperationCodec,
        body: &[u8],
        client: grants::Client,
    ) -> Result<Response, Failure> {
        // Every missing listener, also one gone before a reconnect, answers
        // through the switch gate.
        match self.request_once(codec, body, client).await {
            Err(Failure::DaemonUnavailable) => Err(self.absent_listener(false)),
            result => result,
        }
    }

    async fn request_once(
        &self,
        codec: &OperationCodec,
        body: &[u8],
        client: grants::Client,
    ) -> Result<Response, Failure> {
        let operation = codec.operation().name;
        let stream = self.connect().await?;
        let subject = Self::subject_for_start(&self.config, client)?;
        if !super::diagnostic::tracks(operation) {
            let client = self.attach_subject(stream, [operation], &subject).await?;
            return client.request(self.connect().await?, codec, body).await;
        }

        // A cached read never holds an attachment lock. The daemon checks
        // the grant's scope and deadline on every request.
        let cached = self.cached_client(operation, &subject).await;
        let mut stream = if let Some(client) = &cached {
            let response = client.request(stream, codec, body).await?;
            if !response.needs_attachment() {
                return Ok(response);
            }
            None
        } else {
            Some(stream)
        };

        let gate = Arc::clone(
            self.attachment_locks
                .lock()
                .await
                .entry(operation)
                .or_default(),
        );
        let attachment = match gate.try_lock() {
            Ok(lock) => lock,
            Err(_) => {
                // This stream would sit idle while another call attaches.
                drop(stream.take());
                gate.lock().await
            }
        };
        let refreshed = self.cached_client(operation, &subject).await;
        let client = match refreshed {
            Some(client) if Some(&client) != cached.as_ref() => client,
            _ => {
                let stream = match stream.take() {
                    Some(stream) => stream,
                    None => self.connect().await?,
                };
                let client = self.attach_subject(stream, [operation], &subject).await?;
                self.status_handles
                    .lock()
                    .await
                    .insert(operation, (subject, client.clone()));
                client
            }
        };
        drop(attachment);
        let stream = match stream {
            Some(stream) => stream,
            None => self.connect().await?,
        };
        client.request(stream, codec, body).await
    }

    /// Reuse the CLI principal's status scope when a supervisor starts an
    /// already running root. A missing listener can proceed to writer admission.
    pub(super) async fn running_status(&self) -> Result<Option<Value>, Failure> {
        let codec = OperationCodec::new("node/status")?;
        match self.request(&codec, b"{}", grants::Client::Cli).await {
            Ok(response) => response.into_data().map(Some),
            Err(Failure::DaemonUnavailable) => Ok(None),
            // A foreground start may finish an interrupted switch itself
            // when no other writer holds the root.
            Err(Failure::StatusRead {
                code: super::manifest::schema::Code::Busy,
                ..
            }) if matches!(self.absent_listener(true), Failure::DaemonUnavailable) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// The reply when no listener answers: `busy` while a network switch
    /// runs or waits for recovery (spec 13 §3.1), never a stopped node.
    fn absent_listener(&self, starting: bool) -> Failure {
        #[cfg(unix)]
        if let Ok(data) = self.root(RootKind::Data)
            && let Err(busy) = super::network_switch::gate(data, &self.config, starting)
        {
            return busy;
        }
        #[cfg(windows)]
        let _ = starting;
        Failure::DaemonUnavailable
    }

    async fn cached_client(&self, operation: &str, subject: &grants::Subject) -> Option<Client> {
        self.status_handles
            .lock()
            .await
            .get(operation)
            .filter(|(saved, _)| saved == subject)
            .map(|(_, client)| client.clone())
    }

    async fn connect(&self) -> Result<PrivateStream, Failure> {
        #[cfg(all(test, unix))]
        if let Some(streams) = &self.test_streams {
            return streams
                .lock()
                .unwrap()
                .pop_front()
                .ok_or(Failure::DaemonUnavailable);
        }
        let root = self.root(RootKind::Data)?;
        #[cfg(unix)]
        return connection::connect(root, &self.data_path).await;
        #[cfg(windows)]
        return connection::connect(root).await;
    }

    #[cfg(all(test, unix))]
    pub(super) fn use_test_streams(&mut self, streams: impl IntoIterator<Item = PrivateStream>) {
        self.test_streams = Some(std::sync::Mutex::new(streams.into_iter().collect()));
    }

    pub(crate) fn root(&self, kind: RootKind) -> Result<&Root, Failure> {
        self.roots[kind as usize]
            .as_ref()
            .ok_or(Failure::DataRootDenied)
    }
}

/// The pin of an opened directory, as the approvals record it for the
/// confirmed data directory.
pub(super) fn directory_pin(root: &Root) -> std::io::Result<String> {
    match approvals::identity(root)? {
        super::codec::Value::String(pin) => Ok(pin),
        _ => Err(ErrorKind::InvalidData.into()),
    }
}

pub(super) fn approved(selected: Option<&Path>) -> Result<Launcher, Failure> {
    open_approvals(selected)
}

pub(super) fn approved_for_start(selected: Option<&Path>) -> Result<Launcher, Failure> {
    open_approvals(selected)
}

/// Record an approval as `approve-dir` does after its terminal confirmation.
#[cfg(test)]
pub(super) fn save_approval(config: &Root, kind: RootKind, path: &Path) -> std::io::Result<()> {
    let path = path.to_str().ok_or(ErrorKind::InvalidInput)?;
    approvals::save(config, kind, path)
}

fn open_approvals(selected: Option<&Path>) -> Result<Launcher, Failure> {
    let config = private::config_dir(false).map_err(|error| approval_error(selected, error))?;
    Launcher::select(&config, selected)
}

fn approval_error(selected: Option<&Path>, error: std::io::Error) -> Failure {
    if error.kind() == ErrorKind::NotFound {
        missing_approval(selected)
    } else {
        Failure::input_io(error)
    }
}

/// An approved path that now names a symlink, junction or other reparse
/// point is refused as Unix refuses the symlink (ELOOP), not as an access
/// decision.
fn bind_error(error: std::io::Error) -> Failure {
    #[cfg(windows)]
    if nacre_host::windows::files::is_reparse_refusal(&error) {
        return Code::Unverified.into();
    }
    Failure::required_io(error, Code::Unverified)
}

fn missing_approval(selected: Option<&Path>) -> Failure {
    if selected.is_some() {
        Failure::DataRootDenied
    } else {
        Failure::NoDataRoot
    }
}

#[cfg(all(test, unix))]
mod tests;

#[cfg(all(test, windows))]
#[tokio::test]
async fn win_launcher_uses_the_approved_pipe_and_keeps_each_handle_scoped() {
    use std::time::Duration;

    use nacre_crypto::Net;
    use tokio::{sync::watch, time::timeout};

    use super::{
        admit::{Admission, Check, Hosting, Policy},
        journal::Journal,
        roots::tests::TestTree,
        units::WorkHeight,
    };

    struct MissingStatus;

    impl Policy for MissingStatus {
        type Intent = ();
        type HumanReview = ();

        fn height(&self) -> Result<WorkHeight, Code> {
            Ok(WorkHeight::new(0))
        }

        fn read(&self, _: &Check<'_, (), ()>) -> Result<(), Code> {
            Err(Code::MissingData)
        }
    }

    let tree = TestTree::new();
    let parent = tree.root();
    let config = parent.private_child("config", true).unwrap();
    parent.private_child("data", true).unwrap();
    let path = tree.0.join("data");
    approvals::save(&config, RootKind::Data, path.to_str().unwrap()).unwrap();
    private::replace(&config, grants::POLICY_FILE, br#"{"version":1,"grants":[
        {"principal":"operator","client":"cli","network":7,"fork":42,"operations":["chain/head","node/status"]},
        {"principal":"contributor","client":"mcp","network":7,"fork":42,"operations":["chain/head"]},
        {"principal":"browser","client":"dashboard","network":7,"fork":42,"operations":["chain/head"]}
    ]}"#).unwrap();
    let launcher = Launcher::from_config(&config, &path).unwrap();
    let data = launcher.root(RootKind::Data).unwrap();
    let auth = launcher.start_auth(Net::new(7, 42).unwrap()).unwrap();
    let admission = Arc::new(Admission::new(
        auth,
        Journal::open(data).unwrap(),
        MissingStatus,
        Hosting::Standalone,
    ));
    let listeners = connection::Listeners::bind(0, data).unwrap();
    let origin = format!("http://{}", listeners.tcp_addr());
    private::replace(
        data,
        "api.port",
        listeners.tcp_addr().port().to_string().as_bytes(),
    )
    .unwrap();
    let (stop, ending) = watch::channel(false);
    let server = tokio::spawn(listeners.serve_host(admission, ending));

    let status = OperationCodec::new("node/status").unwrap();
    let response = launcher
        .request(&status, b"{}", grants::Client::Cli)
        .await
        .unwrap();
    assert_eq!(
        response.into_data().unwrap_err().details().1,
        Code::MissingData
    );

    let subject = Launcher::subject_for_start(&config, grants::Client::Cli).unwrap();
    let scoped = launcher
        .cached_client("node/status", &subject)
        .await
        .unwrap();
    let head = OperationCodec::new("chain/head").unwrap();
    let response = scoped
        .request(launcher.connect().await.unwrap(), &head, b"{}")
        .await
        .unwrap();
    assert_eq!(
        response.into_data().unwrap_err().details().1,
        Code::PermissionDenied
    );
    let denied = launcher
        .request(&status, b"{}", grants::Client::Mcp)
        .await
        .err()
        .unwrap();
    assert_eq!(
        denied.details(),
        (
            3,
            Code::PermissionDenied,
            "Permission denied.",
            "Use a handle approved for this operation.",
        )
    );

    let bootstrap = super::auth::Auth::read_bootstrap(data).unwrap();
    let ticket_request = serde_json::json!({"origin":origin}).to_string();
    for (client, principal, status) in [
        ("cli", "operator", 403),
        ("mcp", "contributor", 403),
        ("dashboard", "browser", 200),
    ] {
        let body = serde_json::json!({
            "principal":principal, "client":client, "network":7, "fork":42,
            "operations":["chain/head"], "seconds":60,
        });
        let attached = connection::exchange(
            launcher.connect().await.unwrap(),
            CONTROLS[0].path,
            &bootstrap,
            body.to_string().as_bytes(),
        )
        .await
        .unwrap();
        assert_eq!(attached.status.as_u16(), 200);
        let attached: serde_json::Value = serde_json::from_slice(&attached.body).unwrap();
        let handle = attached["data"]["handle"].as_str().unwrap();
        let reply = connection::exchange(
            launcher.connect().await.unwrap(),
            CONTROLS[2].path,
            handle,
            ticket_request.as_bytes(),
        )
        .await
        .unwrap();
        assert_eq!(reply.status.as_u16(), status, "{client}");
        let raw = std::str::from_utf8(&reply.body).unwrap();
        assert!(!raw.contains(&bootstrap) && !raw.contains(handle));
        let reply: serde_json::Value = serde_json::from_str(raw).unwrap();
        if client == "dashboard" {
            assert_eq!(reply["data"]["ticket"].as_str().unwrap().len(), 43);
        } else {
            assert_eq!(reply["error"]["code"], "permission-denied");
            assert_eq!(reply["error"]["message"], "Permission denied.");
        }
    }

    let ticket = launcher.dashboard_ticket().await.unwrap();
    let prefix = format!("{origin}/#ticket=");
    let secret = ticket["url"]
        .as_str()
        .unwrap()
        .strip_prefix(&prefix)
        .unwrap();
    assert!(grants::fingerprint(secret).is_ok());
    assert!((1..=120).contains(&ticket["expiresIn"].as_u64().unwrap()));
    assert!(ticket.get("data").is_none());
    private::replace(
        &config,
        grants::POLICY_FILE,
        br#"{"version":1,"grants":[]}"#,
    )
    .unwrap();
    let denied = launcher.dashboard_ticket().await.unwrap_err();
    assert_eq!(denied.details().1, Code::PermissionDenied);

    stop.send_replace(true);
    timeout(Duration::from_secs(30), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
