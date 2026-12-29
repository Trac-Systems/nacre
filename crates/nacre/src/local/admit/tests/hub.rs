//! Host consent records on a standalone daemon.

use serde_json::json;

use super::*;
use crate::local::{
    grants::Subject,
    hub::{self, Consent},
};

fn record(fixture: &Fixture, consent: u8, permissions: &[&str], requests: u32, fees: u128) {
    let rows = if consent == 0 {
        json!([])
    } else {
        json!([{"principal":"operator","client":"dashboard","network":7,"fork":42,
            "consent":hex([consent; 32]),"permissions":permissions,
            "requests":requests,"fees":fees,"spend":100,"expiry":20}])
    };
    private::replace(
        &fixture.config,
        hub::FILE,
        json!({"version":1,"consents":rows}).to_string().as_bytes(),
    )
    .unwrap();
}

fn live(fixture: &Fixture) -> Consent {
    let subject = Subject {
        principal: "operator".into(),
        client: Client::Dashboard,
        net: Net::new(7, 42).unwrap(),
    };
    hub::consent(&fixture.config, &subject).unwrap().unwrap()
}

fn usage<P: Policy>(admission: &Admission<P>, grant: GrantId) -> Budget {
    admission
        .lock()
        .unwrap()
        .journal
        .usage(grant)
        .unwrap()
        .clone()
}

fn request<'a>(
    admission: &'a Admission<TestPolicy>,
    browser: &'a Browser,
    raw: &'a str,
    id: u8,
) -> Result<EffectPermit<'a, TestPolicy>> {
    admission.admit(
        browser.caller(),
        "serve/request",
        raw.as_bytes(),
        attempt(id, Effect::ExternalRequest),
    )
}

#[test]
fn torn_hosted_attempt_leaves_neither_counter_charged() {
    let fixture = Fixture::new();
    record(&fixture, 1, &["money", "p2p"], 2, 4);
    let consent = live(&fixture);
    let admission = fixture.start(TestPolicy::new(5), Hosting::Standalone);
    let handle = fixture.browser(&admission);
    let body = input("serve/request", &budget(ACCOUNT, 0, 4, 100, 100, 20));
    drop(request(&admission, &handle, &body, 1).unwrap());
    drop(admission);

    // Simulate a crash leaving everything except the last byte durable.
    let log = std::fs::OpenOptions::new()
        .write(true)
        .open(fixture.data_path().join("journal/attempts.v1"))
        .unwrap();
    log.set_len(log.metadata().unwrap().len() - 1).unwrap();
    log.sync_all().unwrap();
    drop(log);

    let restarted = fixture.reopen(TestPolicy::new(5), Hosting::Standalone);
    assert_eq!(usage(&restarted, consent.grant), Budget::default());
    assert_eq!(used(&restarted), Budget::default());
    let handle = fixture.browser(&restarted);
    drop(request(&restarted, &handle, &body, 1).unwrap());
    assert_eq!(usage(&restarted, consent.grant), used(&restarted));
    assert_eq!(used(&restarted).requests, 1);
}

/// The host consent gates each counted effect by money and p2p approval,
/// and its own durable counter intersects the authority's and the request's
/// cumulative caps. A timed out attempt and its retry use requests=2, and a
/// third attempt stays refused after reattach, an authority change and a
/// daemon restart.
#[test]
fn hub_limits() {
    let fixture = Fixture::new();
    record(&fixture, 1, &["p2p"], 2, 4);
    let admission = fixture.start(TestPolicy::new(5), Hosting::Standalone);
    let handle = fixture.browser(&admission);
    let body = input("serve/request", &budget(ACCOUNT, 0, 4, 100, 100, 20));
    let calls = AtomicUsize::new(0);
    let run = |admission: &Admission<TestPolicy>, browser: &Browser, raw: &str, id| {
        request(admission, browser, raw, id).and_then(|permit| instrument(permit, &calls))
    };

    // Missing approvals refuse before any authority or reservation. Reads
    // need neither.
    denied(run(&admission, &handle, &body, 1), Code::PermissionDenied);
    let build = input("work/build", &budget(ACCOUNT, 0, 4, 100, 100, 20));
    denied(
        admission.admit(
            handle.caller(),
            "work/build",
            build.as_bytes(),
            attempt(1, Effect::Work),
        ),
        Code::PermissionDenied,
    );
    record(&fixture, 1, &["money"], 2, 4);
    denied(run(&admission, &handle, &body, 1), Code::PermissionDenied);
    admission
        .admit(handle.caller(), "node/status", b"{}", Attempt::Read)
        .unwrap()
        .execute(|_, _, _| Ok(()))
        .unwrap();
    assert_eq!(used(&admission), Budget::default());

    // Each of the host, authority and request ceilings refuses alone.
    record(&fixture, 1, &["money", "p2p"], 2, 4);
    let consent = live(&fixture);
    admission
        .update(|_, policy| policy.debit = caps(0, 5, 0, 0, 0).amounts)
        .unwrap();
    denied(run(&admission, &handle, &body, 1), Code::LimitExceeded);
    admission
        .update(|_, policy| policy.debit = caps(0, 3, 0, 0, 0).amounts)
        .unwrap();
    let narrow = input("serve/request", &budget(ACCOUNT, 0, 4, 2, 100, 20));
    denied(run(&admission, &handle, &narrow, 1), Code::LimitExceeded);
    admission
        .update(|_, policy| policy.limits = caps(5, 2, 100, 100, 100))
        .unwrap();
    denied(run(&admission, &handle, &body, 1), Code::LimitExceeded);
    admission
        .update(|_, policy| {
            policy.limits = caps(5, 100, 100, 100, 100);
            policy.debit = caps(0, 1, 0, 0, 0).amounts;
        })
        .unwrap();
    assert_eq!(used(&admission), Budget::default());
    assert_eq!(calls.load(Relaxed), 0);

    // The first attempt starts, then its response times out.
    let permit = request(&admission, &handle, &body, 1).unwrap();
    let (permit, ()) = permit.prepare(|_| Ok(())).unwrap();
    denied(
        permit.execute::<()>(|_, _, _| {
            calls.fetch_add(1, Relaxed);
            Err(Code::Unavailable)
        }),
        Code::Unavailable,
    );
    assert_eq!(usage(&admission, consent.grant), caps(1, 1, 0, 0, 0));
    // The retry is a separately authorized attempt and uses the second request.
    run(&admission, &handle, &body, 2).unwrap();
    let exhausted = caps(2, 2, 0, 0, 0);
    assert_eq!(usage(&admission, consent.grant), exhausted);
    assert_eq!(used(&admission), exhausted);
    denied(run(&admission, &handle, &body, 3), Code::LimitExceeded);

    // Reattachment and a fresh authority grant keep the host's counter.
    let again = fixture.browser(&admission);
    denied(run(&admission, &again, &body, 4), Code::LimitExceeded);
    let other = GrantId([23; 32]);
    admission.register_grant(other).unwrap();
    admission.update(|_, policy| policy.grant = other).unwrap();
    denied(run(&admission, &again, &body, 5), Code::LimitExceeded);
    assert_eq!(usage(&admission, other), Budget::default());
    assert_eq!(calls.load(Relaxed), 2);
    drop(admission);

    let restarted = fixture.reopen(TestPolicy::new(5), Hosting::Standalone);
    denied(
        restarted.admit(again.caller(), "node/status", b"{}", Attempt::Read),
        Code::Unauthenticated,
    );
    let after = fixture.browser(&restarted);
    denied(run(&restarted, &after, &body, 6), Code::LimitExceeded);
    assert_eq!(usage(&restarted, consent.grant), exhausted);
    assert_eq!(calls.load(Relaxed), 2);

    // A replaced or withdrawn consent needs a reattach. A new consent ID is
    // the host's new cumulative grant.
    record(&fixture, 2, &["money", "p2p"], 2, 4);
    for operation in ["node/status", "serve/request"] {
        let raw = if operation == "node/status" {
            "{}"
        } else {
            &body
        };
        denied(
            restarted.admit(after.caller(), operation, raw.as_bytes(), Attempt::Read),
            Code::PermissionDenied,
        );
    }
    let renewed = fixture.browser(&restarted);
    run(&restarted, &renewed, &body, 7).unwrap();
    assert_eq!(usage(&restarted, live(&fixture).grant), caps(1, 0, 0, 0, 0));
    assert_eq!(usage(&restarted, consent.grant), exhausted);
    record(&fixture, 0, &[], 0, 0);
    denied(run(&restarted, &renewed, &body, 8), Code::PermissionDenied);
    let standalone = fixture.browser(&restarted);
    record(&fixture, 2, &["money", "p2p"], 2, 4);
    denied(
        restarted.admit(standalone.caller(), "node/status", b"{}", Attempt::Read),
        Code::PermissionDenied,
    );
    assert_eq!(calls.load(Relaxed), 3);
}

#[test]
fn consent_status_reads_live_limits_and_durable_usage() {
    let fixture = Fixture::new();
    record(&fixture, 1, &["money", "p2p"], 2, 4);
    let admission = fixture.start(TestPolicy::new(5), Hosting::Standalone);
    let handle = fixture.browser(&admission);
    let status = |admission: &Admission<TestPolicy>, handle: &Browser| {
        admission
            .admit(handle.caller(), "consent/status", b"{}", Attempt::Read)?
            .consent_status()
    };

    let before = status(&admission, &handle).unwrap();
    let host = before.get("host").unwrap();
    assert_eq!(host.get("expired"), Some(&Value::Bool(false)));
    assert_eq!(
        host.get("caps").unwrap().get("requests"),
        Some(&Value::Integer(2))
    );
    assert_eq!(
        host.get("used").unwrap().get("requests"),
        Some(&Value::Integer(0))
    );

    let body = input("serve/request", &budget(ACCOUNT, 0, 4, 100, 100, 20));
    drop(request(&admission, &handle, &body, 1).unwrap());
    drop(admission);
    let admission = fixture.reopen(TestPolicy::new(5), Hosting::Standalone);
    let handle = fixture.browser(&admission);
    let after = status(&admission, &handle).unwrap();
    let used = after.get("host").unwrap().get("used").unwrap();
    assert_eq!(used.get("requests"), Some(&Value::Integer(1)));
    record(&fixture, 2, &["p2p"], 2, 4);
    denied(status(&admission, &handle), Code::PermissionDenied);
}
