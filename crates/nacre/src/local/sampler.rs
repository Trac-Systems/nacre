//! Locally provisioned archive checks for a sampler candidate.

use std::{path::PathBuf, time::Duration};

use nacre_order::node::At;
use tokio::time::{Instant, timeout};

use crate::failure::input_io_code;

use super::{
    auth::Auth,
    branch::{at, at_value},
    client::Client,
    codec::{OperationCodec, Value, decode_document},
    connection::{self, SocketIdentity},
    daemon::object,
    manifest::schema::Code,
    private,
    retention::CHECK,
    roots::Root,
};

const DIR: &str = "sampler";
const PROFILE: &str = "profile.json";
const PROFILE_SHAPE: &str = "{version:U,genesis:H,split:H|null,at:At,sources:[{operator:Label,minimum:Label,directory:Text},3]}";
const HANDLES: [&str; 3] = ["archive-1.handle", "archive-2.handle", "archive-3.handle"];
const RECHECK: Duration = Duration::from_secs(30);
/// The bound on one source's live check, including the archive's replay of
/// its retained history before it answers.
pub(super) const DEADLINE: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Mode {
    Sample,
    All,
}

impl Mode {
    fn parse(value: Option<&Value>) -> Result<Self, Code> {
        match value.and_then(Value::as_str) {
            Some("sample") => Ok(Self::Sample),
            Some("all") => Ok(Self::All),
            _ => Err(Code::Unverified),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Sample => "sample",
            Self::All => "all",
        }
    }
}

#[derive(Clone, PartialEq)]
struct Candidate {
    genesis: At,
    genesis_id: Value,
    split: Value,
    at: At,
}

impl Candidate {
    fn request(&self, challenge: [u8; 32]) -> Value {
        object([
            ("challenge", hex(challenge)),
            ("genesis", self.genesis_id.clone()),
            ("split", self.split.clone()),
            ("at", at_value(self.at)),
        ])
    }

    fn check(&self, request: &Value, response: &Value, minimum: Mode) -> Result<(), Code> {
        if response.get("challenge") != request.get("challenge") {
            return Err(Code::StaleReference);
        }
        if ["genesis", "split", "at"]
            .iter()
            .any(|field| response.get(field) != request.get(field))
        {
            return Err(Code::WrongBranch);
        }
        let boundary = response.get("boundary").ok_or(Code::Unverified)?;
        if at(boundary)? != self.genesis || Mode::parse(response.get("mode"))? < minimum {
            return Err(Code::Unverified);
        }
        if ["checked", "custody", "available"]
            .iter()
            .any(|field| response.get(field) != Some(&Value::Bool(true)))
        {
            return Err(Code::MissingData);
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq)]
struct Source {
    operator: String,
    minimum: Mode,
    endpoint: Result<Endpoint, Code>,
}

#[derive(Clone, PartialEq)]
struct Endpoint {
    directory: PathBuf,
    socket: SocketIdentity,
    client: Client,
}

impl Endpoint {
    fn observe(policy: &Root, directory: &str, handle: &str) -> Result<Self, Code> {
        let path = PathBuf::from(directory);
        let root = Root::approve_data(directory).map_err(|error| input_io_code(&error))?;
        #[cfg(unix)]
        let socket =
            connection::socket_identity(&root, &path).map_err(|error| error.details().1)?;
        // A Windows archive's endpoint is its published API pipe.
        #[cfg(windows)]
        let socket = connection::socket_identity(&root).map_err(|error| error.details().1)?;
        let bytes = private::read(policy, handle, 64).map_err(|error| input_io_code(&error))?;
        let handle = std::str::from_utf8(&bytes).map_err(|_| Code::Unauthenticated)?;
        let client =
            Client::new(handle.trim_end_matches('\n')).map_err(|_| Code::Unauthenticated)?;
        Ok(Self {
            directory: path,
            socket,
            client,
        })
    }

    async fn query(&self, candidate: &Candidate) -> Result<(Value, Value), Code> {
        let path = self.directory.to_str().ok_or(Code::Unverified)?;
        let root = Root::approve_data(path).map_err(|error| input_io_code(&error))?;
        let current = || {
            #[cfg(unix)]
            let socket = connection::socket_identity(&root, &self.directory)
                .map_err(|error| error.details().1)?;
            #[cfg(windows)]
            let socket = connection::socket_identity(&root).map_err(|error| error.details().1)?;
            (socket == self.socket)
                .then_some(())
                .ok_or(Code::StaleReference)
        };
        current()?;
        // A direct local daemon has an on-disk bootstrap. Proxied channels
        // must be provisioned with the archive's scoped read handle.
        if Auth::read_bootstrap_for_request(&root)
            .is_ok_and(|bootstrap| self.client.matches_handle(&bootstrap))
        {
            return Err(Code::PermissionDenied);
        }
        #[cfg(unix)]
        let stream = connection::connect(&root, &self.directory).await;
        #[cfg(windows)]
        let stream = connection::connect(&root).await;
        let stream = stream.map_err(|error| error.details().1)?;
        current()?;
        let mut challenge = [0; 32];
        getrandom::fill(&mut challenge).map_err(|_| Code::Unavailable)?;
        let request = candidate.request(challenge);
        let codec = OperationCodec::new(CHECK)?;
        let body = codec.encode_request(&request)?;
        let response = self
            .client
            .request(stream, &codec, &body)
            .await
            .and_then(|response| response.into_data())
            .map_err(|error| error.details().1)?;
        current()?;
        Ok((request, response))
    }
}

#[derive(Clone, PartialEq)]
pub(super) struct Poll {
    candidate: Candidate,
    sources: [Source; 3],
}

impl Poll {
    fn observe(data: &Root, genesis: At) -> Result<Self, Code> {
        let dir = data.open_dir(DIR).map_err(|error| input_io_code(&error))?;
        private::check_private_dir(&dir).map_err(|error| input_io_code(&error))?;
        let bytes = private::read(&dir, PROFILE, 16384).map_err(|error| input_io_code(&error))?;
        let value = decode_document(&bytes, PROFILE_SHAPE).map_err(|_| Code::Unverified)?;
        if value.get("version") != Some(&Value::Integer(1)) {
            return Err(Code::Unverified);
        }
        let genesis_id = hex(genesis.block_id);
        let point = at(value.get("at").ok_or(Code::Unverified)?)?;
        let split = value.get("split").ok_or(Code::Unverified)?.clone();
        if value.get("genesis") != Some(&genesis_id)
            || point.network != genesis.network
            || (point.fork == 0) != (split == Value::Null)
            || (point.height == 0 && point != genesis)
        {
            return Err(Code::WrongBranch);
        }
        let [first, second, third] = value
            .get("sources")
            .and_then(Value::as_array)
            .unwrap_or(&[])
        else {
            return Err(Code::Unverified);
        };
        let source = |value: &Value, handle| {
            let operator = value
                .get("operator")
                .and_then(Value::as_str)
                .ok_or(Code::Unverified)?;
            if operator.is_empty()
                || !operator.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'-' | b'_' | b'.')
                })
            {
                return Err(Code::Unverified);
            }
            let directory = value
                .get("directory")
                .and_then(Value::as_str)
                .ok_or(Code::Unverified)?;
            Ok(Source {
                operator: operator.into(),
                minimum: Mode::parse(value.get("minimum"))?,
                endpoint: Endpoint::observe(&dir, directory, handle),
            })
        };
        Ok(Self {
            candidate: Candidate {
                genesis,
                genesis_id,
                split,
                at: point,
            },
            sources: [
                source(first, HANDLES[0])?,
                source(second, HANDLES[1])?,
                source(third, HANDLES[2])?,
            ],
        })
    }

    fn duplicate(&self, slot: usize) -> bool {
        let source = &self.sources[slot];
        self.sources.iter().enumerate().any(|(index, other)| {
            index != slot
                && (source.operator == other.operator
                    || matches!((&source.endpoint, &other.endpoint), (Ok(a), Ok(b))
                        if a.socket == b.socket || a.client == b.client))
        })
    }

    async fn query(&self, slot: usize) -> Report {
        let source = &self.sources[slot];
        let queried = match &source.endpoint {
            Ok(endpoint)
                if self.sources.iter().enumerate().any(|(index, source)| {
                    index != slot
                        && source
                            .endpoint
                            .as_ref()
                            .is_ok_and(|other| other.client == endpoint.client)
                }) =>
            {
                Err(Code::PermissionDenied)
            }
            Ok(endpoint) => timeout(DEADLINE, endpoint.query(&self.candidate))
                .await
                .unwrap_or(Err(Code::Unavailable)),
            Err(code) => Err(*code),
        };
        let mut report = match queried {
            Ok((request, response)) => Report {
                error: self
                    .candidate
                    .check(&request, &response, source.minimum)
                    .err(),
                response: Some(response),
            },
            Err(code) => Report {
                response: None,
                error: Some(code),
            },
        };
        if self.duplicate(slot) {
            report.error = Some(Code::PermissionDenied);
        }
        report
    }

    pub(super) async fn query_all(&self) -> [Report; 3] {
        let (first, second, third) = tokio::join!(self.query(0), self.query(1), self.query(2));
        [first, second, third]
    }
}

pub(super) struct Report {
    response: Option<Value>,
    error: Option<Code>,
}

pub(super) struct Sampler {
    profile: Result<Poll, Code>,
    reports: Option<[Report; 3]>,
    due: Instant,
}

impl Sampler {
    pub(super) fn open(data: &Root, genesis: At) -> Self {
        Self {
            profile: Poll::observe(data, genesis),
            reports: None,
            due: Instant::now(),
        }
    }

    fn observe(&mut self, data: &Root, genesis: At) {
        let profile = Poll::observe(data, genesis);
        if self.profile != profile {
            self.profile = profile;
            self.reports = None;
            self.due = Instant::now();
        }
    }

    pub(super) fn begin(&mut self, data: &Root, genesis: At) -> Option<Poll> {
        self.observe(data, genesis);
        let poll = self.profile.as_ref().ok()?;
        (Instant::now() >= self.due).then(|| {
            self.due = Instant::now() + RECHECK;
            poll.clone()
        })
    }

    pub(super) fn still_current(&mut self, data: &Root, genesis: At, poll: &Poll) -> bool {
        self.observe(data, genesis);
        self.profile.as_ref() == Ok(poll)
    }

    pub(super) fn finish(&mut self, data: &Root, genesis: At, poll: Poll, reports: [Report; 3]) {
        if self.still_current(data, genesis, &poll) {
            self.reports = Some(reports);
        }
    }

    pub(super) fn candidate(&self, genesis: At) -> At {
        self.profile
            .as_ref()
            .map_or(genesis, |poll| poll.candidate.at)
    }

    pub(super) fn sources(&self) -> Option<[Value; 3]> {
        let poll = self.profile.as_ref().ok()?;
        Some(std::array::from_fn(|slot| {
            let source = &poll.sources[slot];
            let report = self.reports.as_ref().map(|reports| &reports[slot]);
            let error = report.and_then(|report| report.error).or_else(|| {
                if poll.duplicate(slot) {
                    Some(Code::PermissionDenied)
                } else {
                    source.endpoint.as_ref().err().copied()
                }
            });
            object([
                ("identity", text(&source.operator)),
                ("minimum", text(source.minimum.label())),
                (
                    "response",
                    report
                        .and_then(|report| report.response.clone())
                        .unwrap_or(Value::Null),
                ),
                (
                    "error",
                    error.map_or(Value::Null, |code| text(code.as_str())),
                ),
            ])
        }))
    }

    pub(super) fn warning(&self) -> String {
        match &self.profile {
            Err(code) => format!("Archive agreement pending. Sampler profile: {}.", code.as_str()),
            Ok(poll) if (0..poll.sources.len()).any(|slot| poll.duplicate(slot)) => {
                "Archive agreement pending. Sources share an operator, socket or read handle.".into()
            }
            Ok(_) if self.reports.as_ref().is_some_and(|reports| {
                reports.iter().all(|report| report.error.is_none() && report.response.is_some())
            }) => "All three archives report the candidate checked and available. Local work and sample proofs are pending.".into(),
            Ok(_) => "Archive agreement pending. All three live checks must match the candidate and satisfy the configured requirements.".into(),
        }
    }
}

fn hex(id: [u8; 32]) -> Value {
    Value::String(blake3::Hash::from_bytes(id).to_hex().to_string())
}

fn text(text: &str) -> Value {
    Value::String(text.into())
}

#[cfg(test)]
mod tests;
