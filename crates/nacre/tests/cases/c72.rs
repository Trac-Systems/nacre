//! External checks on the real foreground daemon. The host names
//! one exact checker for each principal with both disclosure and payment
//! approved, yet the closed 09 §5 profile answers unsupported on both
//! listeners, the CLI and MCP before any reference resolves, so nothing is
//! disclosed, paid or sent.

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

const EXTERNAL: &str = "serve/check-external";
const PAID: &str = "serve/paid-check";
// Grant and attach scopes are sorted.
const OWNERS: &[&str] = &[EXTERNAL, PAID];

pub(super) const CASES: &[Case] = &[Case {
    name: "closed_checker_calls",
    covers: &[Key::Operation(EXTERNAL), Key::Operation(PAID)],
    run: closed_checker_calls,
}];

/// The host's owner-only policy: each principal may disclose to and pay one
/// checker on the published network.
fn write_policy(data: &Path, checker: &str, payer: &str, head: At) {
    let checkers: Vec<_> = [Identity::Cli, Identity::Mcp]
        .into_iter()
        .zip([0x60u8, 0x61])
        .map(|(identity, grant)| {
            json!({"principal":identity.principal(),"network":head.network,"fork":head.fork,
                "checker":checker,"disclose":true,
                "payment":{"account":payer,"fees":"1000000","spend":"1000"},
                "grant":hash_text([grant; 32]),"requests":4,"expiry":head.height + 100})
        })
        .collect();
    let policy = json!({"version":1,"checkers":checkers});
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

fn closed_checker_calls(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    let fixture = &*fixture;
    check_owners(inventory, OWNERS, true);
    let data = fixture.data();
    let genesis = provision(&data);
    let head = publish_first(&data, &genesis, Check::Sample);
    let checker = hash_text([9; 32]);
    let payer = hash_text([7; 32]);
    write_policy(&data, &checker, &payer, head);
    let mut cli = OWNERS.to_vec();
    cli.insert(0, "chain/head");
    fixture.grants(&cli, OWNERS);
    let Some((_node, endpoints)) = start(fixture, head) else {
        return Outcome::BindSkipped;
    };
    let mut clients = Clients::new(fixture, endpoints, OWNERS);
    let reference = |kind: &str, byte: u8, bytes: &str| {
        json!({"type":kind,"id":hash_text([byte; 32]),"bytes":bytes})
    };
    let budget = json!({"account":payer,"key_id":0,"fee_cap":"1000000","spend_cap":"1000",
        "expiry":(head.height + 100).to_string(),"requests":1});
    // The closed profile answers before the evidence or payment references
    // resolve, so neither needs to exist.
    for (operation, input) in [
        (
            EXTERNAL,
            json!({"evidence":reference("DisputeEvidence", 1, "9000"),"checker":checker,
                "disclose":true}),
        ),
        (
            PAID,
            json!({"evidence":reference("DisputeEvidence", 1, "9000"),
                "payment":reference("SignedTx", 2, "8000"),"checker":checker,"disclose":true,
                "budget":budget}),
        ),
    ] {
        let http = clients.http(operation, &input, 409);
        assert_eq!(http["error"]["code"], "unsupported", "{operation}: {http}");
        let cli = Call::new(operation, input.clone()).cli(fixture, 3);
        assert_eq!(cli, http, "CLI {operation}");
        assert_eq!(clients.tool(operation, &input), http, "MCP {operation}");
    }
    Outcome::Passed
}
