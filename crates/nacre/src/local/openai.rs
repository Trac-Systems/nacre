//! A local OpenAI-compatible chat endpoint over `chat/complete`.
//!
//! Off by default. `nacre node start --openai-port <port>` (or
//! `NACRE_OPENAI_PORT`) serves `GET /v1/models` and `POST /v1/chat/completions`
//! on 127.0.0.1 only, beside the pinned local binding, which it never changes.
//! A chat-only key in `<data>/chat.key` authenticates it. Requests map onto the
//! chat operation's input and run its plan, template, memory bound, generator
//! and output parser, so a greedy reply equals the chat/complete result. Nothing
//! is recorded: no job, no stored prompt and no log line.
//!
//! Model `nacre` is the stable release from the shared selector and
//! `nacre-latest` the explicit latest checked release. Every other model name
//! is not found.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};

use crate::failure::Failure;

use super::{admit::Admission, codec::Value, daemon::Node, manifest::schema::Code, roots::Root};

pub(crate) mod cli;
mod key;
mod reply;
mod request;
mod server;
mod stream;
#[cfg(test)]
mod tests;

/// The stable alias: the shared selector's default release.
pub(super) const MODEL: &str = "nacre";
/// The explicit latest alias: the checked current release, with a warning.
pub(super) const LATEST: &str = "nacre-latest";
/// Both aliases in discovery order.
pub(super) const MODELS: [&str; 2] = [MODEL, LATEST];
/// The node start field carrying the requested port, set by the CLI only.
pub(super) const PORT_FIELD: &str = "openai_port";
/// The node start field carrying the stable wait, set by the CLI only.
pub(super) const WAIT_FIELD: &str = "stable_wait";

/// The chat options of a foreground node start: the listener port, if
/// requested, and the stable wait every chat entry selects with.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Start {
    pub(super) port: Option<u16>,
    pub(super) wait: super::stable::Wait,
}

impl Start {
    /// Read both CLI-only start fields. A wait outside 2016..=4032 refuses
    /// the start.
    pub(super) fn requested(fields: &Value) -> Result<Self, Failure> {
        let wait = match fields.get(WAIT_FIELD) {
            None => super::stable::Wait::DEFAULT,
            Some(value) => value
                .as_str()
                .ok_or(cli::WAIT)
                .and_then(|text| super::stable::Wait::parse(text).map_err(|_| cli::WAIT))?,
        };
        Ok(Self {
            port: requested_port(fields),
            wait,
        })
    }
}

/// The port a node start requested, if any. Only the CLI sets the field.
pub(super) fn requested_port(fields: &Value) -> Option<u16> {
    fields
        .get(PORT_FIELD)
        .and_then(Value::as_u32)
        .and_then(|port| u16::try_from(port).ok())
}

/// The listener of a running node.
pub(super) struct Running {
    port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl Running {
    pub(super) fn port(&self) -> u16 {
        self.port
    }

    /// Wait for the listener to close after `node/stop`, with its replies.
    pub(super) async fn finish(self) {
        let _ = self.task.await;
    }

    pub(super) fn abort(&self) {
        self.task.abort();
    }
}

/// Bind the requested loopback port and serve it until the node stops. A
/// failure refuses the node start: the operator asked for the endpoint.
pub(super) async fn start(
    port: Option<u16>,
    data: &Root,
    admission: &Arc<Admission<Node>>,
) -> Result<Option<Running>, Failure> {
    let Some(port) = port else {
        return Ok(None);
    };
    key::ensure(data).map_err(|error| {
        listener_failure(
            Code::Unavailable,
            "The chat key file could not be created.",
            format!("Check the data directory, then retry ({}).", error.kind()),
        )
    })?;
    let listener = server::Listener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
        .await
        .map_err(|error| {
            let code = match error.kind() {
                std::io::ErrorKind::AddrInUse => Code::Busy,
                std::io::ErrorKind::PermissionDenied => Code::PermissionDenied,
                _ => Code::Unavailable,
            };
            listener_failure(
                code,
                "The OpenAI-compatible chat port could not be opened.",
                format!(
                    "Free 127.0.0.1:{port} or choose another --openai-port ({}).",
                    error.kind()
                ),
            )
        })?;
    let port = listener.port();
    let stop = admission
        .update(|_, node| {
            node.15.openai_port = Some(port);
            node.6.subscribe()
        })
        .map_err(Failure::Interface)?;
    let server = Arc::new(server::Server::new(
        Arc::clone(admission),
        data.clone(),
        port,
    ));
    let task = tokio::spawn(listener.serve(server, stop));
    Ok(Some(Running { port, task }))
}

/// The startup line beside "Listening on ..." (no key, no prompt).
pub(super) fn startup_line(port: u16) -> String {
    let address = base_url(port);
    format!(
        "OpenAI-compatible chat on {address} (model \"{MODEL}\" for the stable release or \"{LATEST}\" for the latest; show the key with `nacre chat key`)."
    )
}

fn base_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}/v1")
}

pub(super) fn status(port: Option<u16>) -> Value {
    super::daemon::object([
        ("enabled", Value::Bool(port.is_some())),
        (
            "address",
            port.map_or(Value::Null, |port| Value::String(base_url(port))),
        ),
    ])
}

fn listener_failure(code: Code, message: &'static str, hint: String) -> Failure {
    Failure::StatusRead {
        code,
        message,
        hint,
    }
}

/// Drive the endpoint over in-memory connections, as the daemon tests do.
#[cfg(test)]
pub(super) mod testing {
    use std::sync::Arc;

    use super::{
        super::{admit::Admission, daemon::Node, roots::Root},
        key, server,
    };

    pub(in crate::local) use server::QUEUE;

    pub(in crate::local) struct Endpoint(Arc<server::Server>);

    impl Endpoint {
        pub(in crate::local) fn new(
            admission: Arc<Admission<Node>>,
            data: Root,
            port: u16,
        ) -> Self {
            Self(Arc::new(server::Server::new(admission, data, port)))
        }

        pub(in crate::local) fn waiting(&self) -> usize {
            self.0.waiting()
        }

        pub(in crate::local) fn after_generation(&self, effect: impl FnOnce() + Send + 'static) {
            *self.0.after_generation.lock().unwrap() = Some(Box::new(effect));
        }

        /// A client stream whose peer is served like an accepted TCP connection.
        pub(in crate::local) fn connect(&self) -> tokio::io::DuplexStream {
            self.connect_with_capacity(1 << 16)
        }

        pub(in crate::local) fn connect_with_capacity(
            &self,
            capacity: usize,
        ) -> tokio::io::DuplexStream {
            let (client, served) = tokio::io::duplex(capacity);
            tokio::spawn(Arc::clone(&self.0).connection(served));
            client
        }
    }

    pub(in crate::local) fn key(data: &Root) -> String {
        key::ensure(data).unwrap()
    }

    pub(in crate::local) fn rotate(data: &Root) {
        key::rotate(data).unwrap();
    }
}
