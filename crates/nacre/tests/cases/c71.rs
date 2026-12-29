//! The gated provider controls on the real foreground daemon. The
//! host names a provider and an operator grant for each principal, yet the
//! closed 09 §5 profile answers unsupported on both listeners, the CLI and
//! MCP before any effect. serve/stop has nothing to stop.

use std::{fs, io::Write as _, path::Path};

use nacre_order::node::{At, Check};
use serde_json::{Value, json};

use super::{
    Case, Key, Outcome,
    c22::{provision, publish_first},
    c30::{Call, check_owners},
    clients::{Fixture, Identity, private_dirs},
    fixture::hash_text,
    foreground::start,
    matrix::Clients,
};

const PRICE: &str = "serve/set-price";
const REQUEST: &str = "serve/request";
const START: &str = "serve/start";
const STATUS: &str = "serve/status";
const STOP: &str = "serve/stop";
// Grant and attach scopes are sorted.
const OWNERS: &[&str] = &[REQUEST, PRICE, START, STOP];
const SCOPE: &[&str] = &[REQUEST, PRICE, START, STATUS, STOP];

pub(super) const CASES: &[Case] = &[Case {
    name: "closed_service_controls",
    covers: &[
        Key::Operation(REQUEST),
        Key::Operation(PRICE),
        Key::Operation(START),
        Key::Operation(STOP),
    ],
    run: closed_service_controls,
}];

/// The host's owner-only policy: the provider with its consented prices and
/// an operator grant for both principals on the published network.
fn write_policy(data: &Path, provider: &str, head: At) {
    let operators: Vec<_> = [Identity::Cli, Identity::Mcp]
        .into_iter()
        .zip([0x40u8, 0x41])
        .map(|(identity, grant)| {
            json!({"principal":identity.principal(),"network":head.network,"fork":head.fork,
                "grant":hash_text([grant; 32]),"requests":4,"expiry":head.height + 100})
        })
        .collect();
    let policy = json!({"version":1,
        "provider":{"account":provider,"price_in":"3","price_out":"9"},"operators":operators});
    let service = data.join("service");
    private_dirs(&service);
    let mut file = fs::OpenOptions::new();
    file.write(true).create_new(true);
    // A Windows file inherits the private directory's owner-only entry.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut file, 0o600);
    file.open(service.join("policy.json"))
        .unwrap()
        .write_all(policy.to_string().as_bytes())
        .unwrap();
}

/// The same refusal from both listeners, the CLI and MCP.
fn refused(
    clients: &mut Clients<'_, '_>,
    fixture: &Fixture<'_>,
    (operation, input): (&'static str, Value),
    status: u16,
    code: &str,
) {
    let http = clients.http(operation, &input, status);
    assert_eq!(http["ok"], false, "{operation}: {http}");
    assert_eq!(http["error"]["code"], code, "{operation}: {http}");
    let cli = Call::new(operation, input.clone()).cli(fixture, 3);
    assert_eq!(cli, http, "CLI {operation}");
    assert_eq!(clients.tool(operation, &input), http, "MCP {operation}");
}

fn closed_service_controls(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    let fixture = &*fixture;
    check_owners(inventory, OWNERS, true);
    let data = fixture.data();
    let genesis = provision(&data);
    let head = publish_first(&data, &genesis, Check::Sample);
    let provider = hash_text([7; 32]);
    write_policy(&data, &provider, head);
    let mut cli = SCOPE.to_vec();
    cli.insert(0, "chain/head");
    fixture.grants(&cli, SCOPE);
    let Some((_node, endpoints)) = start(fixture, head) else {
        return Outcome::BindSkipped;
    };
    let mut clients = Clients::new(fixture, endpoints, SCOPE);

    let stopped = json!({"ok":true,"data":{"enabled":false,"account":provider,"epoch":"0",
        "price_in":"3","price_out":"9","tabs":"0"}});
    assert_eq!(clients.same(STATUS, &[], json!({})), stopped);
    let price = json!({"price_in":"3","price_out":"9"});
    let budget = json!({"account":provider,"key_id":0,"fee_cap":"0","spend_cap":"0",
        "expiry":(head.height + 100).to_string(),"requests":1});
    let reference = |kind: &str, byte: u8, bytes: &str| {
        json!({"type":kind,"id":hash_text([byte; 32]),"bytes":bytes})
    };
    // The closed profile answers before the Release, request or quote
    // references resolve, so none needs to exist.
    for call in [
        (
            START,
            json!({"account":provider,"release":reference("Release", 1, "82"),
                "price":price,"budget":budget}),
        ),
        (PRICE, json!({"account":provider,"price":price})),
        (
            REQUEST,
            json!({"request":reference("Request", 2, "400"),
                "quote":reference("Announcement", 3, "5000"),"unprotected":true,
                "budget":budget}),
        ),
    ] {
        refused(&mut clients, fixture, call, 409, "unsupported");
    }
    assert_eq!(
        clients.same(STOP, &[], json!({})),
        json!({"ok":true,"data":{"accepted":false}})
    );
    assert_eq!(clients.same(STATUS, &[], json!({})), stopped);
    Outcome::Passed
}
