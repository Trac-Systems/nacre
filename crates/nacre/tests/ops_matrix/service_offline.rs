//! The gated provider lifecycle on a fixture daemon with a
//! registered provider and a funded tab, through both daemon listeners, CLI
//! JSON and the actual stdio tool, for allowed and denied principals. While
//! the 09 §5 profile is closed every gated row answers unsupported. With
//! the simulated enabled profile: start, reprice and request under price
//! consent, the worst bill and explicit unprotected opt-in; stop releases
//! the store pin; no transport command is ever issued.

use std::path::Path;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};

use super::{
    Clients, Fixture, binaries,
    clients::{Endpoints, Transport, private_dirs},
    daemon_process::{ChildMode, DaemonProcess},
    error,
    fixture::{atomic_write, copy_node_catalog, copy_tokenizer, write_node_definition},
};

const PRICE: &str = "serve/set-price";
const REQUEST: &str = "serve/request";
const START: &str = "serve/start";
const STATUS: &str = "serve/status";
const STOP: &str = "serve/stop";
// Grant and attach scopes are sorted.
const SCOPE: &[&str] = &[
    "chain/head",
    "jobs/import",
    "jobs/read",
    "jobs/status",
    REQUEST,
    PRICE,
    START,
    STATUS,
    STOP,
];

pub(super) fn control(child: &mut DaemonProcess, command: &str) -> Value {
    serde_json::from_str(&child.control(command)).unwrap()
}

/// Write the fixture's object bytes into the import root and import them
/// for both principals. Returns the Ref.
pub(super) fn import(
    clients: &mut Clients<'_, '_>,
    data: &Path,
    name: &str,
    object: &Value,
) -> Value {
    let bytes = URL_SAFE_NO_PAD
        .decode(object["bytes"].as_str().unwrap())
        .unwrap();
    atomic_write(&data.join(name), &bytes).unwrap();
    let reference = &object["ref"];
    let args = json!({"path":name,"type":reference["type"],"bytes":reference["bytes"],
        "digest":reference["id"]});
    for job in clients.http_jobs("jobs/import", &args) {
        assert_eq!(clients.http_status(&job)["data"]["state"], "complete");
    }
    let mcp = clients.tool("jobs/import", &args);
    let job = mcp["data"]["job_id"].as_str().unwrap();
    assert_eq!(clients.mcp_status(job)["data"]["state"], "complete");
    reference.clone()
}

/// The same refusal on both listeners, the CLI and the stdio tool. The
/// denied handle gets permission-denied on both listeners.
pub(super) fn refusal(
    clients: &mut Clients<'_, '_>,
    (operation, args, input): (&str, &[String], &Value),
    status: u16,
    code: &str,
) {
    let http = clients.http(operation, input, status);
    assert_eq!(http["error"]["code"], code, "{operation}: {http}");
    assert_eq!(
        clients.cli(operation, &words(args), 3),
        http,
        "CLI {operation}"
    );
    let mcp = if code == "human-action-required" {
        clients.tool_without_approval(operation, input)
    } else {
        clients.tool(operation, input)
    };
    assert_eq!(mcp, http, "MCP {operation}");
}

fn budget(account: &str, key_id: u32, spend_cap: &str) -> Value {
    json!({"account":account,"key_id":key_id,"fee_cap":"0","spend_cap":spend_cap,
        "expiry":"1000","requests":40})
}

/// serve/start input and its CLI flags.
fn start(
    provider: &str,
    release: &Value,
    prices: [&str; 2],
    budget: &Value,
) -> (Value, Vec<String>) {
    let price = json!({"price_in":prices[0],"price_out":prices[1]});
    let input = json!({"account":provider,"release":release,"price":price,"budget":budget});
    let args = [
        "--account",
        provider,
        "--release",
        &release.to_string(),
        "--price",
        &price.to_string(),
        "--budget",
        &budget.to_string(),
    ];
    (input, args.map(str::to_owned).to_vec())
}

fn reprice(provider: &str, prices: [&str; 2]) -> (Value, Vec<String>) {
    let price = json!({"price_in":prices[0],"price_out":prices[1]});
    let args = ["--account", provider, "--price", &price.to_string()];
    (
        json!({"account":provider,"price":price}),
        args.map(str::to_owned).to_vec(),
    )
}

pub(super) fn words(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}

fn job(reply: &Value) -> &str {
    let id = reply["data"]["job_id"].as_str();
    id.unwrap_or_else(|| panic!("{reply}"))
}

/// The Service document a completed start job holds, read with `read`.
fn service_document(status: &Value, mut read: impl FnMut(Value) -> Value) -> Value {
    assert_eq!(status["data"]["state"], "complete", "{status}");
    let bytes = |reply: Value| {
        assert_eq!(reply["ok"], true, "{reply}");
        URL_SAFE_NO_PAD
            .decode(reply["data"].as_str().unwrap())
            .unwrap()
    };
    let input = |id: &Value| json!({"id":id,"length":1048576,"offset":"0"});
    let descriptor: Value =
        serde_json::from_slice(&bytes(read(input(&status["data"]["result"]["id"])))).unwrap();
    assert_eq!(descriptor["kind"], "Service");
    serde_json::from_slice(&bytes(read(input(&descriptor["digest"])))).unwrap()
}

struct Offer {
    input: Value,
    args: Vec<String>,
}

/// Import one fixture quote and request and build the serve/request call.
#[allow(clippy::too_many_arguments)]
fn offer(
    clients: &mut Clients<'_, '_>,
    child: &mut DaemonProcess,
    data: &Path,
    name: &str,
    terms: &str,
    unprotected: bool,
    budget: &Value,
) -> Offer {
    let made = control(child, &format!("offer {terms}"));
    let quote = import(clients, data, &format!("{name}-quote.nbe"), &made["quote"]);
    let request = import(
        clients,
        data,
        &format!("{name}-request.nbe"),
        &made["request"],
    );
    let reporter = budget["account"].as_str().unwrap();
    let input = json!({"request":request,"quote":quote,"unprotected":unprotected,
        "budget":budget,"filing_reporter":reporter});
    let args = [
        "--request",
        &request.to_string(),
        "--quote",
        &quote.to_string(),
        "--unprotected",
        &unprotected.to_string(),
        "--budget",
        &budget.to_string(),
        "--filing-reporter",
        reporter,
    ];
    Offer {
        input,
        args: args.map(str::to_owned).to_vec(),
    }
}

#[test]
fn service_offline() {
    let fixture = Fixture::new(binaries());
    let data = fixture.data();
    write_node_definition(&data);
    copy_node_catalog(&data);
    copy_tokenizer(&data);
    private_dirs(&data.join("service"));
    atomic_write(
        &fixture.config().join("approvals.json"),
        json!({"version":1,"data":data,"import":data})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    fixture.grants(SCOPE, SCOPE);
    let daemon = fixture.test_command();
    let mut child = DaemonProcess::launch(
        Path::new(daemon.get_program()),
        fixture.root(),
        ChildMode::ServiceOffline,
    );
    let ready: Value = serde_json::from_str(&child.event()).unwrap();
    let endpoints = Endpoints {
        tcp: ready["tcp"].as_str().unwrap().parse().unwrap(),
        unix: Endpoints::private_endpoint(&data),
    };
    assert!(endpoints.tcp.ip().is_loopback());
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);
    let provider = ready["provider"].as_str().unwrap();
    let client = ready["client"].as_str().unwrap();
    let height: u64 = ready["at"]["height"].as_str().unwrap().parse().unwrap();
    let status = |enabled: bool, prices: [&str; 2]| {
        json!({"ok":true,"data":{"enabled":enabled,"account":provider,"epoch":"0",
            "price_in":prices[0],"price_out":prices[1],"tabs":"1"}})
    };
    let ack = |accepted: bool| json!({"ok":true,"data":{"accepted":accepted}});
    let stopped = status(false, ["3", "9"]);
    assert_eq!(clients.same(STATUS, &[], json!({})), stopped);

    let release = import(
        &mut clients,
        &data,
        "release.nbe",
        &control(&mut child, &format!("release {height}")),
    );
    let provider_budget = budget(provider, 0, "0");
    let consented = start(provider, &release, ["3", "9"], &provider_budget);
    let consented = (START, consented.1.as_slice(), &consented.0);
    let (price_input, price_args) = reprice(provider, ["4", "12"]);
    let repriced = (PRICE, price_args.as_slice(), &price_input);
    let mut client_budget = budget(client, 0, "1000000");
    client_budget["fee_cap"] = json!("1000000000");
    // Worst bill ceil((3 * 2 + 9 * 8) / 1000000) = 1 at the head Release.
    let protected = offer(
        &mut clients,
        &mut child,
        &data,
        "protected",
        &format!("3 9 3 9 2 8 1 {height}"),
        false,
        &client_budget,
    );
    let request = (REQUEST, protected.args.as_slice(), &protected.input);

    // The closed profile refuses every gated row before any effect.
    // serve/stop has nothing to stop.
    for call in [consented, repriced, request] {
        refusal(&mut clients, call, 409, "unsupported");
    }
    assert_eq!(clients.same(STOP, &[], json!({})), ack(false));
    assert_eq!(control(&mut child, "pinned"), Value::Null);

    control(&mut child, "open-profile");
    // Start needs the host's exact prices, the provider account and the
    // fixed provider key.
    let unconsented = start(provider, &release, ["4", "12"], &provider_budget);
    refusal(
        &mut clients,
        (START, &unconsented.1, &unconsented.0),
        403,
        "human-action-required",
    );
    let other = start(client, &release, ["3", "9"], &budget(client, 0, "0"));
    refusal(
        &mut clients,
        (START, &other.1, &other.0),
        403,
        "permission-denied",
    );
    let keyed = start(provider, &release, ["3", "9"], &budget(provider, 1, "0"));
    refusal(
        &mut clients,
        (START, &keyed.1, &keyed.0),
        403,
        "permission-denied",
    );
    // Repricing needs a running service.
    let (current, current_args) = reprice(provider, ["3", "9"]);
    refusal(
        &mut clients,
        (PRICE, &current_args, &current),
        404,
        "not-found",
    );

    // Start on one listener. The job completes with the Service and the
    // store pins the exact Release.
    let started = clients.endpoints.post(
        Transport::Unix,
        "/v1/serve/start",
        &clients.allowed,
        &consented.2.to_string(),
        200,
    );
    let state = clients.http_status(job(&started));
    let document = service_document(&state, |input| clients.http("jobs/read", &input, 200));
    let serving = status(true, ["3", "9"]);
    assert_eq!(document, serving["data"]);
    assert_eq!(clients.same(STATUS, &[], json!({})), serving);
    let pinned = control(&mut child, "pinned");
    assert_eq!(pinned, ready["at"], "the start Release is the ready head");
    refusal(&mut clients, consented, 409, "busy");

    // Repricing needs the host's consent to the new prices first.
    refusal(&mut clients, repriced, 403, "human-action-required");
    control(&mut child, "consent 4 12");
    assert_eq!(clients.same(STATUS, &[], json!({})), serving);
    refusal(
        &mut clients,
        (PRICE, &current_args, &current),
        403,
        "human-action-required",
    );
    let applied = clients.endpoints.post(
        Transport::Unix,
        "/v1/serve/set-price",
        &clients.allowed,
        &price_input.to_string(),
        200,
    );
    assert_eq!(applied, ack(true));
    let price_args = words(&price_args);
    assert_eq!(
        clients.same(PRICE, &price_args, price_input.clone()),
        ack(false)
    );
    let repriced_status = status(true, ["4", "12"]);
    control(&mut child, "reopen-service");
    assert_eq!(control(&mut child, "pinned"), pinned);
    assert_eq!(clients.same(STATUS, &[], json!({})), repriced_status);
    control(&mut child, "consent 5 13");
    control(&mut child, "reopen-service");
    assert_eq!(control(&mut child, "pinned"), Value::Null);
    assert_eq!(
        clients.same(STATUS, &[], json!({})),
        status(false, ["5", "13"])
    );
    control(&mut child, "consent 4 12");
    control(&mut child, "reopen-service");
    assert_eq!(clients.same(STATUS, &[], json!({})), repriced_status);
    assert_eq!(control(&mut child, "pinned"), pinned);

    // Request consent. A protected request within every bound reaches the
    // absent private transport: unsupported, with nothing recorded or sent.
    refusal(&mut clients, request, 409, "unsupported");
    let cases = [
        // The quote's output price above the request maximum.
        (
            "above-maxima",
            "3 9 3 8 2 8 1",
            &client_budget,
            409,
            "limit-exceeded",
        ),
        // Worst bill 2000000 above the caller's spend cap of 1000000.
        (
            "above-cap",
            "200000000000 200000000000 200000000000 200000000000 2 8 1",
            &client_budget,
            409,
            "limit-exceeded",
        ),
        // Worst bill 4500000 within the deposit, above the tab grant's
        // cumulative 4000000.
        (
            "above-grant",
            "450000000000 450000000000 450000000000 450000000000 2 8 1",
            &budget(client, 0, "9000000"),
            409,
            "limit-exceeded",
        ),
        // Worst bill 6000000 above the 5000000 deposit.
        (
            "above-deposit",
            "600000000000 600000000000 600000000000 600000000000 2 8 1",
            &budget(client, 0, "9000000"),
            409,
            "insufficient-funds",
        ),
        // The next acknowledged sequence is 1.
        (
            "stale-sequence",
            "3 9 3 9 2 8 2",
            &client_budget,
            409,
            "stale-reference",
        ),
        // A fixed tab key has no session.
        (
            "session-key",
            "3 9 3 9 2 8 1",
            &budget(client, 1, "1000000"),
            403,
            "permission-denied",
        ),
        // max_tokens above the quote's 64.
        (
            "over-output",
            "3 9 3 9 2 65 1",
            &client_budget,
            400,
            "invalid-argument",
        ),
    ];
    for (name, terms, budget, status, code) in cases {
        let offer = offer(
            &mut clients,
            &mut child,
            &data,
            name,
            &format!("{terms} {height}"),
            false,
            budget,
        );
        refusal(
            &mut clients,
            (REQUEST, &offer.args, &offer.input),
            status,
            code,
        );
    }
    // Past R + 16 a v1 proof can no longer be filed: the request needs
    // explicit unprotected opt-in.
    control(&mut child, &format!("advance {}", height + 16));
    let terms = format!("3 9 3 9 2 8 1 {height}");
    let late = offer(
        &mut clients,
        &mut child,
        &data,
        "late",
        &terms,
        false,
        &client_budget,
    );
    refusal(
        &mut clients,
        (REQUEST, &late.args, &late.input),
        400,
        "invalid-argument",
    );
    let opted = offer(
        &mut clients,
        &mut child,
        &data,
        "opted",
        &terms,
        true,
        &client_budget,
    );
    refusal(
        &mut clients,
        (REQUEST, &opted.args, &opted.input),
        409,
        "unsupported",
    );
    assert_eq!(control(&mut child, "pending"), false);
    assert_eq!(control(&mut child, "traffic"), 0);

    // Stop releases the pin and keeps the tab. A second stop changes nothing.
    assert_eq!(clients.cli(STOP, &[], 0), ack(true));
    assert_eq!(control(&mut child, "pinned"), Value::Null);
    let consented_stopped = status(false, ["4", "12"]);
    assert_eq!(clients.same(STATUS, &[], json!({})), consented_stopped);
    assert_eq!(clients.same(STOP, &[], json!({})), ack(false));
    refusal(&mut clients, repriced, 404, "not-found");

    // The MCP principal's own operator grant starts at the new consent; a
    // stop on the other listener releases it. An import is bound to the
    // head it was made at, so the Release is imported again at this head.
    let release = import(
        &mut clients,
        &data,
        "release-again.nbe",
        &control(&mut child, &format!("release {height}")),
    );
    let restart = start(provider, &release, ["4", "12"], &provider_budget);
    let started = clients.tool(START, &restart.0);
    let state = clients.mcp_status(job(&started));
    let document = service_document(&state, |input| clients.tool("jobs/read", &input));
    assert_eq!(document, status(true, ["4", "12"])["data"]);
    assert_eq!(control(&mut child, "pinned"), pinned);
    let stopped_tcp = clients.endpoints.post(
        Transport::Tcp,
        "/v1/serve/stop",
        &clients.allowed,
        "{}",
        200,
    );
    assert_eq!(stopped_tcp, ack(true));
    assert_eq!(control(&mut child, "pinned"), Value::Null);
    assert_eq!(control(&mut child, "traffic"), 0);

    // Without the rows in their grants the CLI and MCP refuse every call.
    let started_args = words(&restart.1);
    let request_args = words(&protected.args);
    clients.refused(&[
        (START, started_args.as_slice(), restart.0.clone()),
        (PRICE, price_args.as_slice(), price_input.clone()),
        (REQUEST, request_args.as_slice(), protected.input.clone()),
        (STATUS, &[], json!({})),
        (STOP, &[], json!({})),
    ]);
    assert_eq!(
        clients.endpoints.post(
            Transport::Unix,
            "/v1/serve/stop",
            &clients.denied,
            "{}",
            403
        ),
        error("permission-denied")
    );
}
