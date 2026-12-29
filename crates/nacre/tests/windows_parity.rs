//! Route parity of the shipping executable on one revision.
//!
//! Every inventory route runs through the real CLI and MCP entry points of
//! `CARGO_BIN_EXE_nacre`, the binary without test controls. The full replies
//! are compared with `tests/windows_parity/routes.txt`, which is recorded from
//! the same revision on Unix. A route enabled there but refused here, or the
//! other way round, is an OS-only gap. A route refused identically on both
//! platforms because it has no production owner is correctly disabled.
//! Every OS-only gap fails the test, as every other difference does: no route
//! is exempt, and only Unix may rewrite the record.
#![cfg(any(unix, windows))]

#[cfg(unix)]
#[path = "support/isolated.rs"]
mod isolated;

use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    ffi::OsString,
    fmt::Write as _,
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use serde_json::{Value, json};

const NACRE: &str = env!("CARGO_BIN_EXE_nacre");
const RECORD: &str = "tests/windows_parity/routes.txt";
/// Set to 1 on the recording platform to rewrite the route record.
const RECORD_UPDATE: &str = "NACRE_TEST_PARITY_RECORD";

/// The account context of a probe. Unix selects an empty private HOME. The
/// Windows shipping binary resolves the profile through the known-folder API,
/// so the probe watches that profile's `.nacre` instead of redirecting it.
struct Account {
    #[cfg(unix)]
    tree: isolated::TempTree,
    #[cfg(windows)]
    config: Option<PathBuf>,
}

impl Account {
    fn new() -> Self {
        #[cfg(unix)]
        {
            let tree = isolated::TempTree::new();
            fs::create_dir(tree.0.join("home")).unwrap();
            Self { tree }
        }
        #[cfg(windows)]
        {
            let config = env::var_os("USERPROFILE").map(|home| PathBuf::from(home).join(".nacre"));
            Self { config }
        }
    }

    fn home(&self) -> Option<PathBuf> {
        #[cfg(unix)]
        return Some(self.tree.0.join("home"));
        #[cfg(windows)]
        return self
            .config
            .as_deref()
            .and_then(Path::parent)
            .map(Path::to_path_buf);
    }

    fn command(&self) -> Command {
        let mut command = Command::new(NACRE);
        command.env_clear().stdin(Stdio::null());
        #[cfg(unix)]
        command
            .env("HOME", self.tree.0.join("home"))
            .env("TMPDIR", &self.tree.0)
            .current_dir(&self.tree.0);
        #[cfg(windows)]
        if let Some(root) = env::var_os("SystemRoot") {
            command.env("SystemRoot", root);
        }
        // Test-only spellings must have no effect on the shipping binary.
        command.env("NACRE_NT1_TEST_ACCOUNT_HOME", missing_account());
        command
    }

    /// The probes are reads. They must create nothing in the account.
    fn snapshot(&self) -> BTreeSet<OsString> {
        #[cfg(unix)]
        let directory = Some(self.tree.0.join("home"));
        #[cfg(windows)]
        let directory = self.config.clone();
        directory
            .and_then(|directory| fs::read_dir(directory).ok())
            .into_iter()
            .flatten()
            .map(|entry| entry.unwrap().file_name())
            .collect()
    }
}

fn missing_account() -> PathBuf {
    env::temp_dir().join("nacre-w24-unused-test-account")
}

fn inventory(account: &Account) -> Value {
    let output = account
        .command()
        .args(["--json", "interface", "inventory"])
        .output()
        .expect("run the shipping binary");
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    serde_json::from_slice(&output.stdout).expect("shipping inventory JSON")
}

fn rows<'a>(document: &'a Value, pointer: &str) -> &'a [Value] {
    document
        .pointer(pointer)
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("inventory array {pointer}"))
}

fn text<'a>(row: &'a Value, field: &str) -> &'a str {
    row[field]
        .as_str()
        .unwrap_or_else(|| panic!("inventory text {field} in {row}"))
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum State {
    Enabled,
    Disabled,
    Local,
}

impl State {
    fn label(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::Local => "local",
        }
    }
}

/// One observed route reply with the inventory state of its operation.
struct Reply {
    state: State,
    summary: String,
    full: Value,
}

impl Reply {
    fn line(&self, route: &str) -> String {
        let digest = blake3::hash(self.full.to_string().as_bytes()).to_hex();
        format!(
            "{route}\t{}\t{}\t{}",
            self.state.label(),
            self.summary,
            &digest.as_str()[..32]
        )
    }
}

fn error_code(reply: &Value) -> &str {
    if reply["ok"] == true {
        "ok"
    } else {
        reply["error"]["code"].as_str().unwrap_or("malformed")
    }
}

fn cli_reply(account: &Account, spelling: &str, state: State) -> Reply {
    let words: Vec<_> = spelling
        .strip_prefix("nacre ")
        .unwrap_or_else(|| panic!("CLI spelling {spelling}"))
        .split(' ')
        .collect();
    let output = account
        .command()
        .arg("--json")
        .args(&words)
        .output()
        .unwrap();
    let stdout: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{spelling} printed no JSON reply ({error}): {output:?}"));
    let code = output.status.code();
    Reply {
        state,
        summary: format!(
            "exit={} {}",
            code.map_or_else(|| "none".to_owned(), |code| code.to_string()),
            error_code(&stdout)
        ),
        full: json!({
            "exit": code,
            "stdout": stdout,
            "stderr": String::from_utf8_lossy(&output.stderr),
        }),
    }
}

/// Run one stdio MCP session with every request in order.
fn mcp_session(account: &Account, requests: &[Value]) -> BTreeMap<u64, Value> {
    let mut child = account
        .command()
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut lines = String::new();
    let initialize = json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{
        "protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"w24","version":"1"}}});
    for message in [
        initialize,
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    ]
    .iter()
    .chain(requests)
    {
        writeln!(lines, "{message}").unwrap();
    }
    // A reader thread keeps a full stdout pipe from blocking the session.
    let writer = std::thread::spawn(move || {
        input.write_all(lines.as_bytes()).unwrap();
    });
    let output: Output = child.wait_with_output().unwrap();
    writer.join().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let mut replies = BTreeMap::new();
    for line in String::from_utf8(output.stdout).unwrap().lines() {
        let reply: Value = serde_json::from_str(line).unwrap();
        let id = reply["id"].as_u64().expect("MCP reply to a request");
        assert!(
            replies.insert(id, reply).is_none(),
            "duplicate MCP reply {id}"
        );
    }
    replies
}

struct Routes {
    replies: BTreeMap<String, Reply>,
    tools: BTreeSet<String>,
    resources: BTreeSet<String>,
}

fn observe(account: &Account, document: &Value) -> Routes {
    let operations: BTreeMap<&str, State> = rows(document, "/data/registries/http/operations")
        .iter()
        .map(|row| {
            let enabled = row["handler_registered"].as_bool().unwrap();
            (
                text(row, "name"),
                if enabled {
                    State::Enabled
                } else {
                    State::Disabled
                },
            )
        })
        .collect();
    let mut replies = BTreeMap::new();
    for row in rows(document, "/data/registries/cli/operations") {
        let spelling = text(row, "spelling");
        let state = operations[text(row, "name")];
        replies.insert(
            format!("cli {spelling}"),
            cli_reply(account, spelling, state),
        );
    }
    let stop_check = rows(document, "/data/registries/cli/local_entries")
        .iter()
        .map(|row| text(row, "cli_name"))
        .find(|&spelling| spelling == "nacre node stop-check")
        .expect("stop-check CLI entry");
    replies.insert(
        format!("cli {stop_check}"),
        cli_reply(account, stop_check, State::Local),
    );
    for row in rows(document, "/data/registries/cli/aliases") {
        let spelling = text(row, "spelling");
        let state = operations[text(row, "operation")];
        replies.insert(
            format!("alias {spelling}"),
            cli_reply(account, spelling, state),
        );
    }

    let mut requests = vec![
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":2,"method":"resources/list"}),
    ];
    let mut routes = BTreeMap::new();
    let tools = rows(document, "/data/registries/mcp/operations")
        .iter()
        .map(|row| (text(row, "spelling"), operations[text(row, "name")]))
        .chain(
            rows(document, "/data/registries/mcp/launchers")
                .iter()
                .map(|row| (text(row, "spelling"), State::Local)),
        );
    for (spelling, state) in tools {
        let id = 3 + routes.len() as u64;
        requests.push(json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
            "params":{"name":spelling,"arguments":{}}}));
        routes.insert(id, (format!("mcp {spelling}"), state));
    }
    for resource in rows(document, "/data/registries/mcp/resources") {
        let id = 3 + routes.len() as u64;
        let uri = resource.as_str().unwrap();
        requests.push(json!({"jsonrpc":"2.0","id":id,"method":"resources/read",
            "params":{"uri":uri}}));
        routes.insert(id, (format!("resource {uri}"), State::Local));
    }
    let mut session = mcp_session(account, &requests);
    for (id, (route, state)) in routes {
        let reply = session
            .remove(&id)
            .unwrap_or_else(|| panic!("no MCP reply for {route}"));
        let result = &reply["result"];
        let summary = if route.starts_with("resource ") {
            match result["contents"].as_array() {
                Some(contents) => format!("contents={}", contents.len()),
                None => format!("error={}", reply["error"]["code"]),
            }
        } else {
            format!(
                "isError={} {}",
                result["isError"],
                error_code(&result["structuredContent"])
            )
        };
        replies.insert(
            route,
            Reply {
                state,
                summary,
                full: reply,
            },
        );
    }
    let names = |id: u64, list: &str, field: &str| -> BTreeSet<String> {
        session[&id]["result"][list]
            .as_array()
            .unwrap_or_else(|| panic!("MCP {list}: {}", session[&id]))
            .iter()
            .map(|entry| text(entry, field).to_owned())
            .collect()
    };
    Routes {
        tools: names(1, "tools", "name"),
        resources: names(2, "resources", "uri"),
        replies,
    }
}

fn record_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(RECORD)
}

fn render(replies: &BTreeMap<String, Reply>) -> String {
    let mut out = String::from(
        "# Route record of the shipping binary without a configured data root.\n\
         # route\tinventory state\treply summary\tBLAKE3 prefix of the full reply\n\
         # Regenerate on Unix: NACRE_TEST_PARITY_RECORD=1 cargo test -p nacre --test windows_parity\n",
    );
    for (route, reply) in replies {
        writeln!(out, "{}", reply.line(route)).unwrap();
    }
    out
}

fn parse(record: &str) -> BTreeMap<&str, (&str, &str)> {
    record
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(|line| {
            let (route, rest) = line.split_once('\t').expect("record route");
            let (state, rest) = rest.split_once('\t').expect("record state");
            (route, (state, rest))
        })
        .collect()
}

/// Every difference from the record, with the OS-only gaps apart so that a
/// gap is not mistaken for a changed message or for a route that is correctly
/// disabled on every platform. Both kinds fail the test.
#[derive(Debug, Default)]
struct Differences {
    gaps: Vec<String>,
    other: Vec<String>,
}

impl Differences {
    fn is_empty(&self) -> bool {
        self.gaps.is_empty() && self.other.is_empty()
    }

    /// The failure text: the gaps first, one route per line, then the
    /// details of every difference.
    fn report(&self) -> String {
        let mut out = format!(
            "{} OS-only gaps and {} other differences from {RECORD}",
            self.gaps.len(),
            self.other.len()
        );
        for gap in &self.gaps {
            let (route, _) = gap.split_once("; reply ").unwrap_or((gap, ""));
            write!(out, "\n  gap: {route}").unwrap();
        }
        for line in self.gaps.iter().chain(&self.other) {
            write!(out, "\n{line}").unwrap();
        }
        out
    }
}

fn differences(recorded: &str, current: &BTreeMap<String, Reply>) -> Differences {
    let recorded = parse(recorded);
    let mut found = Differences::default();
    for (route, reply) in current {
        let line = reply.line(route);
        let (_, observed) = line.split_once('\t').unwrap();
        let (state, observed) = observed.split_once('\t').unwrap();
        match recorded.get(route.as_str()) {
            None => found
                .other
                .push(format!("{route}: not in the recorded revision")),
            Some((expected_state, _)) if *expected_state != state => found.gaps.push(format!(
                "{route}: OS-only gap, recorded {expected_state} but {state} here; reply {}",
                reply.full
            )),
            Some((_, expected)) if *expected != observed => found.other.push(format!(
                "{route} ({state}): recorded {expected}, observed {observed}; reply {}",
                reply.full
            )),
            Some(_) => {}
        }
    }
    for route in recorded.keys() {
        if !current.contains_key(*route) {
            found
                .other
                .push(format!("{route}: recorded but missing here"));
        }
    }
    found
}

#[test]
fn shipping_routes_match_the_recorded_revision() {
    let account = Account::new();
    let before = account.snapshot();
    let document = inventory(&account);
    let routes = observe(&account, &document);
    assert_eq!(
        account.snapshot(),
        before,
        "a read probe changed the account"
    );

    // No reply may disclose the account directory.
    if let Some(home) = account.home() {
        let home = home.to_string_lossy().into_owned();
        for (route, reply) in &routes.replies {
            assert!(
                !reply.full.to_string().contains(&home),
                "{route} discloses the account home"
            );
        }
    }

    let mut counts = BTreeMap::<State, usize>::new();
    for reply in routes.replies.values() {
        *counts.entry(reply.state).or_default() += 1;
    }
    println!(
        "Route parity on {}: {} routes ({} enabled, {} disabled without a production owner, {} local)",
        env::consts::OS,
        routes.replies.len(),
        counts.get(&State::Enabled).unwrap_or(&0),
        counts.get(&State::Disabled).unwrap_or(&0),
        counts.get(&State::Local).unwrap_or(&0),
    );
    let current = render(&routes.replies);
    if env::var(RECORD_UPDATE).as_deref() == Ok("1") {
        // A record taken here would turn this platform's gaps into the norm.
        if cfg!(not(unix)) {
            panic!(
                "{RECORD_UPDATE} rewrites the record on Unix only, never on {}",
                env::consts::OS
            );
        }
        fs::create_dir_all(record_path().parent().unwrap()).unwrap();
        fs::write(record_path(), &current).unwrap();
        println!("Recorded {}", record_path().display());
        return;
    }
    let recorded = fs::read_to_string(record_path()).expect("recorded route table");
    let found = differences(&recorded, &routes.replies);
    assert!(found.is_empty(), "{}", found.report());
}

#[test]
fn shipping_mcp_lists_exactly_the_inventory_and_no_hidden_entries() {
    let account = Account::new();
    let document = inventory(&account);
    let routes = observe(&account, &document);
    let expected_tools: BTreeSet<String> = rows(&document, "/data/registries/mcp/operations")
        .iter()
        .chain(rows(&document, "/data/registries/mcp/launchers"))
        .map(|row| text(row, "spelling").to_owned())
        .collect();
    assert_eq!(routes.tools, expected_tools, "MCP tools/list differs");
    let expected_resources: BTreeSet<String> = rows(&document, "/data/registries/mcp/resources")
        .iter()
        .map(|resource| resource.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(routes.resources, expected_resources);

    // Each inventory CLI spelling reaches its operation parser. A hidden or
    // missing command would answer with the unknown-command refusal.
    for (route, reply) in &routes.replies {
        if route.starts_with("cli ") || route.starts_with("alias ") {
            assert_ne!(
                reply.full["stdout"]["error"]["message"], "Unknown command or invalid arguments.",
                "{route} is not routed: {}",
                reply.full
            );
        }
    }
    // Internal launch argv and the fixture spellings are no public commands.
    for argv in [
        &["__observe-launch"][..],
        &["__run-launch"],
        &["--nt1-fixture-child"],
        &["node", "status", "--nt1-fixture-child"],
    ] {
        let output = account.command().arg("--json").args(argv).output().unwrap();
        let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(output.status.code(), Some(1), "{argv:?}: {output:?}");
        assert_eq!(reply["error"]["code"], "invalid-argument", "{argv:?}");
    }
}

#[test]
fn route_differences_name_os_gaps_separately_from_changed_replies() {
    let reply = |state, summary: &str, full| Reply {
        state,
        summary: summary.into(),
        full,
    };
    let mut current = BTreeMap::new();
    current.insert(
        "cli nacre a b".to_owned(),
        reply(State::Enabled, "exit=0 unavailable", json!({"a":1})),
    );
    current.insert(
        "mcp nacre_c".to_owned(),
        reply(State::Disabled, "isError=true unsupported", json!({"c":1})),
    );
    let recorded = render(&current);
    assert!(differences(&recorded, &current).is_empty());
    assert_eq!(
        differences(&recorded, &current).report(),
        format!("0 OS-only gaps and 0 other differences from {RECORD}")
    );

    let mut gap = BTreeMap::new();
    gap.insert(
        "cli nacre a b".to_owned(),
        reply(State::Disabled, "exit=0 unsupported", json!({"a":2})),
    );
    gap.insert(
        "mcp nacre_c".to_owned(),
        reply(State::Disabled, "isError=true unsupported", json!({"c":2})),
    );
    let found = differences(&recorded, &gap);
    assert_eq!((found.gaps.len(), found.other.len()), (1, 1), "{found:?}");
    assert!(found.gaps[0].contains("OS-only gap, recorded enabled but disabled here"));
    assert!(found.other[0].starts_with("mcp nacre_c (disabled): recorded"));
    // A gap fails even when its reply is byte-identical to the record.
    let mut same_reply = BTreeMap::new();
    same_reply.insert(
        "cli nacre a b".to_owned(),
        reply(State::Disabled, "exit=0 unavailable", json!({"a":1})),
    );
    same_reply.insert(
        "mcp nacre_c".to_owned(),
        reply(State::Disabled, "isError=true unsupported", json!({"c":1})),
    );
    let found = differences(&recorded, &same_reply);
    assert!(!found.is_empty() && found.other.is_empty(), "{found:?}");
    let report = found.report();
    let mut lines = report.lines();
    assert_eq!(
        lines.next(),
        Some(format!("1 OS-only gaps and 0 other differences from {RECORD}").as_str())
    );
    assert_eq!(
        lines.next(),
        Some("  gap: cli nacre a b: OS-only gap, recorded enabled but disabled here")
    );
    assert!(
        lines
            .next()
            .unwrap()
            .starts_with("cli nacre a b: OS-only gap")
    );
    assert_eq!(lines.next(), None);

    gap.remove("mcp nacre_c");
    gap.insert(
        "mcp nacre_d".to_owned(),
        reply(State::Enabled, "isError=true unavailable", json!({})),
    );
    let found = differences(&recorded, &gap);
    assert!(
        found
            .other
            .iter()
            .any(|line| line == "mcp nacre_d: not in the recorded revision")
    );
    assert!(
        found
            .other
            .iter()
            .any(|line| line == "mcp nacre_c: recorded but missing here")
    );
}
