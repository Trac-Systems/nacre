use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

use serde_json::{Value, json};

use super::{
    checked_archive,
    clients::{
        Endpoints, Fixture, Identity,
        Transport::{Tcp, Unix},
    },
    daemon_process, error, fixture, foreground, mcp,
};

#[path = "../ops_matrix/op27_28.rs"]
pub(super) mod model_jobs;
#[path = "../ops_matrix/op26.rs"]
pub(super) mod op26;
#[path = "../ops_matrix/op52.rs"]
pub(super) mod op52;
#[path = "../ops_matrix/op54.rs"]
pub(super) mod op54;

/// The CLI principal over HTTP on both listeners, the CLI itself and an
/// MCP stdio session for the separate MCP principal.
pub(super) struct Clients<'a, 'b> {
    fixture: &'a Fixture<'b>,
    pub(super) endpoints: Endpoints,
    pub(super) allowed: String,
    pub(super) denied: String,
    pub(super) mcp: mcp::Session,
    reviewed_tools: BTreeSet<String>,
}

impl<'a, 'b> Clients<'a, 'b> {
    pub(super) fn new(fixture: &'a Fixture<'b>, endpoints: Endpoints, scope: &[&str]) -> Self {
        Self::at(fixture, endpoints, scope, fixture.head().fork)
    }

    pub(super) fn at(
        fixture: &'a Fixture<'b>,
        endpoints: Endpoints,
        scope: &[&str],
        fork: u32,
    ) -> Self {
        let token = fixture.bootstrap();
        let attach = |operations: &[&str]| {
            let mut input = fixture.attach_body(Identity::Cli, operations);
            input["fork"] = json!(fork);
            input["seconds"] = json!(600);
            let reply = endpoints.post(Unix, "/v1/auth/attach", &token, &input.to_string(), 200);
            reply["data"]["handle"].as_str().unwrap().to_owned()
        };
        let allowed = attach(scope);
        let denied = attach(&["chain/head"]);
        let mut mcp = fixture.mcp();
        let reviewed_tools = mcp.request("tools/list", "{}")["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|tool| {
                let metadata = &tool["_meta"]["nacre"];
                metadata["approvalRequired"] == true && metadata["humanGuarded"] == false
            })
            .map(|tool| tool["name"].as_str().unwrap().to_owned())
            .collect();
        Self {
            fixture,
            endpoints,
            allowed,
            denied,
            mcp,
            reviewed_tools,
        }
    }

    pub(super) fn http(&self, operation: &str, input: &Value, status: u16) -> Value {
        let [unix, tcp] = self.listeners(operation, input, status);
        assert_eq!(
            stable(&unix),
            stable(&tcp),
            "{operation} differs between the listeners"
        );
        unix
    }

    /// The same request on the Unix and TCP listeners. A job start returns
    /// a separate job for each request.
    fn listeners(&self, operation: &str, input: &Value, status: u16) -> [Value; 2] {
        let path = format!("/v1/{operation}");
        let body = input.to_string();
        let unix = self
            .endpoints
            .post(Unix, &path, &self.allowed, &body, status);
        let tcp = self
            .endpoints
            .post(Tcp, &path, &self.allowed, &body, status);
        if status != 400 {
            for transport in [Unix, Tcp] {
                assert_eq!(
                    self.endpoints
                        .post(transport, &path, &self.denied, &body, 403),
                    error("permission-denied"),
                    "{operation} with a handle outside its scope"
                );
            }
        }
        [unix, tcp]
    }

    pub(super) fn tool(&mut self, operation: &str, input: &Value) -> Value {
        let tool = format!("nacre_{}", operation.replace(['/', '-'], "_"));
        let body = input.to_string();
        if !self.reviewed_tools.contains(&tool) {
            return self.mcp.call(&tool, &body)["structuredContent"].clone();
        }
        match self.fixture.approved_tool(&mut self.mcp, operation, &body) {
            Ok(reply) => reply["structuredContent"].clone(),
            Err(refusal) => refusal,
        }
    }

    pub(super) fn tool_without_approval(&mut self, operation: &str, input: &Value) -> Value {
        let tool = format!("nacre_{}", operation.replace(['/', '-'], "_"));
        self.mcp.call(&tool, &input.to_string())["structuredContent"].clone()
    }

    #[allow(
        dead_code,
        reason = "The dashboard interface fixture checks the MCP principal over TCP."
    )]
    pub(super) fn reviewed_mcp_http(
        &self,
        handle: &str,
        operation: &str,
        input: &Value,
        status: u16,
    ) -> Value {
        let path = format!("/v1/{operation}");
        let body = input.to_string();
        assert_eq!(
            self.endpoints.post(Tcp, &path, handle, &body, 403),
            error("human-action-required"),
            "MCP-scoped TCP {operation} without approval"
        );
        let reference = match self.fixture.review(operation, &body, "mcp") {
            Ok(reference) => reference,
            Err(refusal) => return refusal,
        };
        let mut request = self.endpoints.request(Tcp, &path, handle, &body);
        request.headers.push(("X-Nacre-Decision", reference));
        self.endpoints.send(Tcp, request, status)
    }

    /// The MCP envelope as an agent gets it. A read on the host's allowlist
    /// answers directly. Any other request answers human-action-required
    /// until the person approves exactly this request on the host's private
    /// terminal, then once with that decision (spec 16, Admission and
    /// launch). A request whose review refuses it gets that refusal.
    pub(super) fn agent(&mut self, operation: &str, input: &Value) -> Value {
        let tool = format!("nacre_{}", operation.replace(['/', '-'], "_"));
        let body = input.to_string();
        let initial = self.mcp.call(&tool, &body)["structuredContent"].clone();
        if !self.reviewed_tools.contains(&tool) {
            return initial;
        }
        assert_eq!(
            initial["error"]["code"], "human-action-required",
            "MCP {operation} without a decision: {initial}"
        );
        let reference = match self.fixture.approve_mcp(operation, input) {
            Ok(reference) => reference,
            Err(refused) => return refused,
        };
        let reply = self.mcp.call_decided(&tool, &body, &reference)["structuredContent"].clone();
        assert_eq!(
            self.mcp.call_decided(&tool, &body, &reference)["structuredContent"]["error"]["code"],
            "stale-reference",
            "MCP {operation} replay of its decision"
        );
        reply
    }

    pub(super) fn cli(&self, operation: &str, args: &[&str], exit: i32) -> Value {
        let (group, method) = operation.split_once('/').unwrap();
        let mut words = vec![group, method];
        words.extend_from_slice(args);
        self.fixture.cli_json(&words, exit)
    }

    /// An immediate request that does not depend on the principal: all
    /// three clients return the same envelope, MCP as an agent gets it.
    pub(super) fn same(&mut self, operation: &str, args: &[&str], input: Value) -> Value {
        let http = self.http(operation, &input, 200);
        assert_eq!(http["ok"], true, "{operation}: {http}");
        assert_eq!(
            stable(&self.cli(operation, args, 0)),
            stable(&http),
            "CLI {operation}"
        );
        assert_eq!(
            stable(&self.agent(operation, &input)),
            stable(&http),
            "MCP {operation}"
        );
        http
    }

    /// Start a job through each client and return each client's pages of
    /// results, read with that client's own principal.
    pub(super) fn job_pages(
        &mut self,
        operation: &str,
        args: &[&str],
        input: Value,
    ) -> [Vec<Value>; 3] {
        let [unix, tcp] = self.listeners(operation, &input, 200);
        let cli = self.cli(operation, args, 0);
        let mcp = self.tool(operation, &input);
        let id = |reply: &Value| {
            let id = reply["data"]["job_id"]
                .as_str()
                .unwrap_or_else(|| panic!("{reply}"));
            assert_eq!(id.len(), 64);
            id.to_owned()
        };
        let ids = [id(&unix), id(&tcp), id(&cli), id(&mcp)];
        for (index, job) in ids.iter().enumerate() {
            assert!(!ids[..index].contains(job), "one job per request");
        }
        let [unix, tcp, cli, mcp] = ids;
        // Background jobs finish on the daemon's worker before their pages.
        let settled = [
            self.http_status(&unix),
            self.http_status(&tcp),
            self.cli_status(&cli),
            self.mcp_status(&mcp),
        ];
        for status in settled {
            assert_eq!(status["data"]["state"], "complete", "{operation}: {status}");
        }
        let read = |clients: &mut Self, input: Value| clients.http("jobs/page", &input, 200);
        let other = self.pages(&tcp, read);
        let unix = self.pages(&unix, read);
        assert_eq!(
            unix, other,
            "{operation} results differ between the listeners"
        );
        [
            unix,
            self.pages(&cli, |clients, input| {
                let mut args = vec!["--job-id", input["job_id"].as_str().unwrap()];
                if let Some(cursor) = input["cursor"].as_str() {
                    args.extend(["--cursor", cursor]);
                }
                clients.cli("jobs/page", &args, 0)
            }),
            self.pages(&mcp, |clients, input| clients.tool("jobs/page", &input)),
        ]
    }

    /// Start a job on both listeners and return both job IDs.
    pub(super) fn http_jobs(&self, operation: &str, input: &Value) -> [String; 2] {
        self.listeners(operation, input, 200).map(|reply| {
            let id = reply["data"]["job_id"].as_str();
            id.unwrap_or_else(|| panic!("{operation}: {reply}"))
                .to_owned()
        })
    }

    pub(super) fn http_status(&self, job: &str) -> Value {
        // Settle on both listeners before comparing them: the job can finish
        // between the Unix and the TCP read.
        let input = json!({"job_id":job});
        let unix = settle(|| self.listeners("jobs/status", &input, 200)[0].clone());
        let [first, tcp] = self.listeners("jobs/status", &input, 200);
        assert_eq!(first, tcp, "jobs/status differs between the listeners");
        assert_eq!(unix["data"]["state"], tcp["data"]["state"], "{unix} {tcp}");
        tcp
    }

    pub(super) fn cli_status(&self, job: &str) -> Value {
        settle(|| self.cli("jobs/status", &["--job-id", job], 0))
    }

    /// The status of an MCP job as its agent reads it.
    pub(super) fn mcp_status(&mut self, job: &str) -> Value {
        let input = json!({"job_id":job});
        settle(|| self.agent("jobs/status", &input))
    }

    fn pages(&mut self, job: &str, mut read: impl FnMut(&mut Self, Value) -> Value) -> Vec<Value> {
        let mut items = Vec::new();
        let mut cursor = Value::Null;
        loop {
            let mut input = json!({"job_id":job});
            if !cursor.is_null() {
                input["cursor"] = cursor;
            }
            let page = read(self, input);
            assert_eq!(page["ok"], true, "{page}");
            items.extend(page["data"]["items"].as_array().unwrap().iter().cloned());
            cursor = page["data"]["next_cursor"].clone();
            if cursor.is_null() {
                return items;
            }
        }
    }

    /// Replace both principals' grants and check that each client refuses
    /// every listed read before any effect.
    pub(super) fn refused(&mut self, cases: &[(&str, &[&str], Value)]) {
        self.fixture.grants(&["chain/head"], &["chain/head"]);
        for (operation, args, input) in cases {
            assert_eq!(
                self.cli(operation, args, 3),
                error("permission-denied"),
                "CLI {operation}"
            );
            assert_eq!(
                self.tool_without_approval(operation, input)["error"]["code"],
                "permission-denied",
                "MCP {operation}"
            );
        }
    }
}

/// Poll a job's status until it leaves queued and running.
pub(super) fn settle(mut status: impl FnMut() -> Value) -> Value {
    let until = Instant::now() + Duration::from_secs(120);
    loop {
        let reply = status();
        let state = reply["data"]["state"].as_str().unwrap_or_default();
        if !matches!(state, "queued" | "running") || Instant::now() > until {
            return reply;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A reply without its live host measurements. Status reports memory and
/// disk use at the moment of each call, so two clients never see
/// the same numbers; every other field must still agree.
pub(super) fn stable(reply: &Value) -> Value {
    let mut reply = reply.clone();
    if let Some(data) = reply.get_mut("data").and_then(Value::as_object_mut) {
        data.remove("resources");
    }
    reply
}
