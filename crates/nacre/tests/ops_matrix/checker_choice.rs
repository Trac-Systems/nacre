//! External checks of provider dispute evidence on a fixture
//! daemon with a registered provider and a client session key that may pay
//! two checker accounts, through both daemon listeners, CLI JSON and the
//! actual stdio tool, for allowed and denied principals. While the 09 §5
//! profile is closed both rows answer unsupported. With the simulated
//! enabled profile: unapproved disclosure, a substituted checker or
//! payment and an unapproved payment are refused; the checker payment
//! counts against the checker grant's own fee and spend caps; a consented
//! check stops at the absent checker transport, so nothing is disclosed,
//! paid or sent. The stdio tool never discloses: spec 16 (Edit,
//! claim and wallet review) allows no MCP disclosure of protected data, so
//! its disclosure guard refuses a check with `disclose: true` before policy,
//! consent or approval, and the MCP grant counts no checker request.

use std::path::Path;

use serde_json::{Value, json};

use super::{
    Clients, Fixture, binaries,
    clients::{Endpoints, private_dirs},
    daemon_process::{ChildMode, DaemonProcess},
    fixture::{atomic_write, copy_node_catalog, copy_tokenizer, write_node_definition},
    service_offline::{control, import, refusal, words},
};

const EXTERNAL: &str = "serve/check-external";
const PAID: &str = "serve/paid-check";
// Grant and attach scopes are sorted.
const SCOPE: &[&str] = &["chain/head", "jobs/import", "jobs/status", EXTERNAL, PAID];
/// One checker payment and its fee reserve: 500000 units at base rate one.
const PAYMENT: u128 = 1_000;
const RESERVE: u128 = 500_000;

struct Call {
    input: Value,
    args: Vec<String>,
}

impl Call {
    fn of(operation: &'static str, input: Value) -> (&'static str, Vec<String>, Value) {
        let args = input
            .as_object()
            .unwrap()
            .iter()
            .flat_map(|(name, value)| {
                let value = value
                    .as_str()
                    .map_or_else(|| value.to_string(), str::to_owned);
                [format!("--{name}"), value]
            })
            .collect();
        (operation, args, input)
    }

    fn external(evidence: &Value, checker: &str, disclose: bool) -> Self {
        let (_, args, input) = Self::of(
            EXTERNAL,
            json!({"evidence":evidence,"checker":checker,"disclose":disclose}),
        );
        Self { input, args }
    }

    fn paid(
        evidence: &Value,
        payment: &Value,
        checker: &str,
        disclose: bool,
        budget: &Value,
    ) -> Self {
        let (_, args, input) = Self::of(
            PAID,
            json!({"evidence":evidence,"payment":payment,"checker":checker,
                "disclose":disclose,"budget":budget}),
        );
        Self { input, args }
    }

    fn refused(&self, clients: &mut Clients<'_, '_>, operation: &str, status: u16, code: &str) {
        refusal(clients, (operation, &self.args, &self.input), status, code);
    }

    /// `refused` for a check with `disclose: true` on the open profile. Both
    /// listeners and the CLI answer `code`. The stdio tool's disclosure guard
    /// answers human-action-required first, and the person's review of the
    /// same MCP request refuses it the same way, so no decision exists for it
    /// (spec 16, Edit, claim and wallet review: no MCP disclosure of
    /// protected data).
    fn disclosing(&self, clients: &mut Clients<'_, '_>, operation: &str, status: u16, code: &str) {
        assert_eq!(self.input["disclose"], true, "{operation}");
        let http = clients.http(operation, &self.input, status);
        assert_eq!(http["error"]["code"], code, "{operation}: {http}");
        assert_eq!(
            clients.cli(operation, &words(&self.args), 3),
            http,
            "CLI {operation}"
        );
        let guarded = clients.tool_without_approval(operation, &self.input);
        let reviewed = clients.tool(operation, &self.input);
        for (what, mcp) in [("guard", guarded), ("review", reviewed)] {
            assert_eq!(
                mcp["error"]["code"], "human-action-required",
                "MCP {what} {operation}: {mcp}"
            );
        }
    }

    /// `disclosing` or `refused`, as the call's disclosure flag selects.
    fn refused_open(
        &self,
        clients: &mut Clients<'_, '_>,
        operation: &str,
        status: u16,
        code: &str,
    ) {
        if self.input["disclose"] == true {
            self.disclosing(clients, operation, status, code);
        } else {
            self.refused(clients, operation, status, code);
        }
    }
}

fn budget(account: &str, key_id: u32, fee_cap: u128, spend_cap: u128) -> Value {
    json!({"account":account,"key_id":key_id,"fee_cap":fee_cap.to_string(),
        "spend_cap":spend_cap.to_string(),"expiry":"1000","requests":40})
}

fn usage(requests: u32, fees: u128, spend: u128) -> Value {
    json!({"requests":requests,"fees":fees.to_string(),"spend":spend.to_string()})
}

/// The journal usage of a checker grant (`0`, `1`) or the tab grant.
fn used(child: &mut DaemonProcess, grant: &str) -> Value {
    control(child, &format!("usage {grant}"))
}

#[test]
fn checker_choice() {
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
        ChildMode::CheckerChoice,
    );
    let ready: Value = serde_json::from_str(&child.event()).unwrap();
    let endpoints = Endpoints {
        tcp: ready["tcp"].as_str().unwrap().parse().unwrap(),
        unix: Endpoints::private_endpoint(&data),
    };
    assert!(endpoints.tcp.ip().is_loopback());
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);
    let client = ready["client"].as_str().unwrap();
    let key_id = u32::try_from(ready["key_id"].as_u64().unwrap()).unwrap();
    let checker = ready["checker"].as_str().unwrap();
    let other = ready["other"].as_str().unwrap();
    let height: u64 = ready["at"]["height"].as_str().unwrap().parse().unwrap();

    // Evidence at the head's Release R, anchored at the head S = R.
    let made = control(&mut child, "evidence");
    let evidence = import(&mut clients, &data, "evidence.nbe", &made);
    let mut object = |clients: &mut Clients<'_, '_>, name: &str, command: &str| {
        let made = control(&mut child, command);
        import(clients, &data, &format!("{name}.nbe"), &made)
    };
    let forged = object(&mut clients, "forged", "evidence forged");
    let unanchored = object(&mut clients, "unanchored", "evidence unanchored");
    let oversized = object(&mut clients, "oversized", "evidence oversized");
    let unknown_id = object(&mut clients, "unknown-id", "evidence out-of-vocabulary");
    let expired_quote = object(&mut clients, "expired-quote", "evidence expired-quote");
    let paying = object(&mut clients, "pay-a", &format!("payment a {PAYMENT}"));
    let substituted = object(&mut clients, "pay-b", &format!("payment b {PAYMENT}"));
    let shared = object(&mut clients, "pay-ab", &format!("payment ab {PAYMENT}"));
    let master = object(
        &mut clients,
        "pay-master",
        &format!("master-payment {PAYMENT}"),
    );
    let allowed = budget(client, key_id, 10 * RESERVE, 10 * PAYMENT);
    let external = Call::external(&evidence, checker, true);
    let paid = Call::paid(&evidence, &paying, checker, true, &allowed);
    let untouched = json!({"spent":"0","nonce":"0","queued":0});

    // Each request on both listeners and the CLI is the first principal's;
    // the stdio tool's is the second's. Fees and payments have room for
    // exactly one round of paid checks, counted on separate caps. Once the
    // profile is open the second principal's disclosing checks stop at the
    // MCP disclosure guard, so its grant counts nothing.
    let caps = format!("{} {} {RESERVE} {PAYMENT}", 3 * RESERVE, 3 * PAYMENT);
    control(&mut child, &format!("consent 1 {caps}"));
    // The closed profile refuses both rows before any consent check, grant
    // or reservation, and nothing is sent.
    external.refused(&mut clients, EXTERNAL, 409, "unsupported");
    paid.refused(&mut clients, PAID, 409, "unsupported");
    assert_eq!(used(&mut child, "0"), usage(0, 0, 0));
    assert_eq!(control(&mut child, "traffic"), 0);

    control(&mut child, "open-profile");
    // The host has not approved disclosure to this checker.
    control(&mut child, "consent 0");
    external.disclosing(&mut clients, EXTERNAL, 403, "human-action-required");
    paid.disclosing(&mut clients, PAID, 403, "human-action-required");

    // Disclosure approved, no payment approved.
    control(&mut child, "consent 1");
    // A checker the host did not name, even one the session may pay.
    Call::external(&evidence, other, true).disclosing(
        &mut clients,
        EXTERNAL,
        403,
        "human-action-required",
    );
    // The caller must confirm the disclosure itself.
    Call::external(&evidence, checker, false).refused(
        &mut clients,
        EXTERNAL,
        400,
        "invalid-argument",
    );
    // Nothing unauthenticated or off the branch is disclosed.
    Call::external(&forged, checker, true).disclosing(&mut clients, EXTERNAL, 409, "unverified");
    Call::external(&unanchored, checker, true).disclosing(
        &mut clients,
        EXTERNAL,
        409,
        "stale-reference",
    );
    // Consent to disclosure never authorizes a payment.
    paid.disclosing(&mut clients, PAID, 403, "human-action-required");
    // A consented check reaches the absent checker transport: one counted
    // request per listener and the CLI and nothing else. The MCP request
    // stopped at the disclosure guard.
    external.disclosing(&mut clients, EXTERNAL, 409, "unsupported");
    assert_eq!(used(&mut child, "0"), usage(3, 0, 0));
    assert_eq!(used(&mut child, "1"), usage(0, 0, 0));

    // Payment approved separately.
    control(&mut child, &format!("consent 1 {caps}"));
    // Authentic evidence that fails filing preflight takes no requests,
    // fees or spend on either route.
    for (invalid, status, code) in [
        (&oversized, 400, "invalid-argument"),
        (&unknown_id, 400, "invalid-argument"),
        (&expired_quote, 409, "stale-reference"),
    ] {
        Call::external(invalid, checker, true).disclosing(&mut clients, EXTERNAL, status, code);
        Call::paid(invalid, &paying, checker, true, &allowed).disclosing(
            &mut clients,
            PAID,
            status,
            code,
        );
    }
    assert_eq!(used(&mut child, "0"), usage(3, 0, 0));
    assert_eq!(used(&mut child, "1"), usage(0, 0, 0));
    let refusals = [
        // Unconfirmed disclosure.
        (
            Call::paid(&evidence, &paying, checker, false, &allowed),
            400,
            "invalid-argument",
        ),
        // The payment goes to another account, or not only to the checker.
        (
            Call::paid(&evidence, &substituted, checker, true, &allowed),
            403,
            "permission-denied",
        ),
        (
            Call::paid(&evidence, &shared, checker, true, &allowed),
            403,
            "permission-denied",
        ),
        // The other checker has no consent of its own.
        (
            Call::paid(&evidence, &substituted, other, true, &allowed),
            403,
            "human-action-required",
        ),
        // Master signatures stay with the human path.
        (
            Call::paid(&evidence, &master, checker, true, &allowed),
            403,
            "human-action-required",
        ),
        // The Budget names the signing session key.
        (
            Call::paid(
                &evidence,
                &paying,
                checker,
                true,
                &budget(client, key_id + 1, 10 * RESERVE, 10 * PAYMENT),
            ),
            403,
            "permission-denied",
        ),
        // The caller's caps bound this payment and its fee reserve.
        (
            Call::paid(
                &evidence,
                &paying,
                checker,
                true,
                &budget(client, key_id, 10 * RESERVE, PAYMENT - 1),
            ),
            409,
            "limit-exceeded",
        ),
        (
            Call::paid(
                &evidence,
                &paying,
                checker,
                true,
                &budget(client, key_id, RESERVE - 1, 10 * PAYMENT),
            ),
            409,
            "limit-exceeded",
        ),
        (
            Call::paid(&forged, &paying, checker, true, &allowed),
            409,
            "unverified",
        ),
    ];
    for (call, status, code) in refusals {
        call.refused_open(&mut clients, PAID, status, code);
    }
    assert_eq!(used(&mut child, "0"), usage(3, 0, 0));

    // A consented paid check is charged to the checker grant alone: the fee
    // reserve on its fee cap and the payment on its spend cap. Neither the
    // evidence nor the payment leaves the node, and the MCP grant pays
    // nothing.
    paid.disclosing(&mut clients, PAID, 409, "unsupported");
    assert_eq!(used(&mut child, "0"), usage(6, 3 * RESERVE, 3 * PAYMENT));
    assert_eq!(used(&mut child, "1"), usage(0, 0, 0));
    assert_eq!(used(&mut child, "tab"), usage(0, 0, 0));
    assert_eq!(control(&mut child, "ring"), untouched);
    assert_eq!(control(&mut child, "traffic"), 0);
    // The first principal's payment caps are spent. A disclosure-only check
    // has no cost and still reaches the transport gate.
    paid.disclosing(&mut clients, PAID, 409, "limit-exceeded");
    external.disclosing(&mut clients, EXTERNAL, 409, "unsupported");
    assert_eq!(used(&mut child, "0"), usage(9, 3 * RESERVE, 3 * PAYMENT));
    assert_eq!(used(&mut child, "1"), usage(0, 0, 0));

    // A filing at the next height must still land by R + 16. An import is
    // bound to the head it was made at, so the same evidence is imported
    // again at each later head.
    control(&mut child, &format!("advance {}", height + 15));
    let last = import(&mut clients, &data, "evidence-15.nbe", &made);
    Call::external(&last, checker, true).disclosing(&mut clients, EXTERNAL, 409, "unsupported");
    control(&mut child, &format!("advance {}", height + 16));
    let late = import(&mut clients, &data, "evidence-16.nbe", &made);
    Call::external(&late, checker, true).disclosing(&mut clients, EXTERNAL, 401, "expired");
    assert_eq!(used(&mut child, "0"), usage(12, 3 * RESERVE, 3 * PAYMENT));
    assert_eq!(control(&mut child, "ring"), untouched);
    assert_eq!(control(&mut child, "traffic"), 0);

    // Without the rows in their grants the CLI and MCP refuse every call
    // that reaches the daemon. A disclosing MCP call still stops at the
    // stdio tool's disclosure guard first.
    let unconfirmed = [
        (EXTERNAL, Call::external(&evidence, checker, false)),
        (
            PAID,
            Call::paid(&evidence, &paying, checker, false, &allowed),
        ),
    ];
    let args = unconfirmed.each_ref().map(|(_, call)| words(&call.args));
    clients.refused(&[
        (EXTERNAL, args[0].as_slice(), unconfirmed[0].1.input.clone()),
        (PAID, args[1].as_slice(), unconfirmed[1].1.input.clone()),
    ]);
    for (operation, call) in [(EXTERNAL, &external), (PAID, &paid)] {
        assert_eq!(
            clients.cli(operation, &words(&call.args), 3)["error"]["code"],
            "permission-denied",
            "CLI {operation}"
        );
        assert_eq!(
            clients.tool_without_approval(operation, &call.input)["error"]["code"],
            "human-action-required",
            "MCP {operation}"
        );
    }
}
