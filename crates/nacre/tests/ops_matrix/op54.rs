//! Build-to-check: a scoped synthetic build result goes straight to
//! work/check-local on the foreground daemon. Stale layout, one unit
//! over and inconsistent public run record evidence are refused, and no private run text
//! reaches a result.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_replay::Stage;
use serde_json::{Value, json};

use super::{
    Clients, Fixture,
    checked_archive::{bundle, publish},
    daemon_process::ChildMode,
    error,
    fixture::{copy_tokenizer, write_node_definition},
    foreground::start,
};

const SCOPE: &[&str] = &["jobs/read", "jobs/status", "work/check-local"];
const CLI_GRANT: &[&str] = &["chain/head", "jobs/read", "jobs/status", "work/check-local"];
/// Text from the private run record and objects. No reply may carry it.
const PRIVATE: &[&str] = &[
    "fixture-private-builder",
    "fixture-v1",
    "inert program",
    "inert result",
];

fn private_text(value: &Value) {
    let text = value.to_string();
    for private in PRIVATE {
        assert!(!text.contains(private), "{private} in {text}");
    }
}

/// Follow a completed check's Artifact to its Verdict with one client's
/// jobs/read.
fn verdict(status: &Value, mut read: impl FnMut(&str) -> Value) -> Value {
    assert_eq!(status["data"]["state"], "complete", "{status}");
    let mut bytes = |id: &str| {
        let reply = read(id);
        let data = reply["data"].as_str().unwrap_or_else(|| panic!("{reply}"));
        URL_SAFE_NO_PAD.decode(data).unwrap()
    };
    let artifact: Value =
        serde_json::from_slice(&bytes(status["data"]["result"]["id"].as_str().unwrap())).unwrap();
    assert_eq!(artifact["kind"], "Verdict", "{artifact}");
    serde_json::from_slice(&bytes(artifact["digest"].as_str().unwrap())).unwrap()
}

fn read_input(id: &str) -> Value {
    json!({"id":id,"offset":"0","length":4096})
}

pub(crate) fn build_to_check(fixture: &Fixture<'_>) -> bool {
    let data = fixture.data();
    let genesis = write_node_definition(&data);
    copy_tokenizer(&data);
    let head = publish(&data, &bundle(&genesis), Stage::MainOne, 1..=2);
    // The fixture child imports the synthetic builds into this root's job
    // store under a registered work-only grant before the daemon starts.
    let staged: Value = serde_json::from_str(&fixture.child_event(ChildMode::Build)).unwrap();
    fixture.grants(CLI_GRANT, SCOPE);
    let Some((_node, endpoints)) = start(fixture, head) else {
        return false;
    };
    let mut clients = Clients::new(fixture, endpoints, SCOPE);
    let input = |payload: &Value| json!({"source":{"head":true},"payload":payload});

    // Each client's principal checks its own build of the same edit.
    let valid = &staged["valid"];
    let payload = valid.to_string();
    let args = ["--source", "head", "--payload", payload.as_str()];
    let mut verdicts = Vec::new();
    for job in clients.http_jobs("work/check-local", &input(valid)) {
        let status = clients.http_status(&job);
        private_text(&status);
        verdicts.push(verdict(&status, |id| {
            clients.http("jobs/read", &read_input(id), 200)
        }));
    }
    let job = clients.cli("work/check-local", &args, 0)["data"]["job_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let status = clients.cli_status(&job);
    private_text(&status);
    verdicts.push(verdict(&status, |id| {
        clients.cli(
            "jobs/read",
            &["--id", id, "--offset", "0", "--length", "4096"],
            0,
        )
    }));
    let job = clients.tool("work/check-local", &input(valid))["data"]["job_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let status = clients.mcp_status(&job);
    private_text(&status);
    verdicts.push(verdict(&status, |id| {
        clients.tool("jobs/read", &read_input(id))
    }));
    let checked = &verdicts[0];
    assert!(
        verdicts.iter().all(|other| other == checked),
        "{verdicts:?}"
    );
    assert_eq!(checked["valid"], true, "{checked}");
    assert_eq!(checked["at"]["height"], "2");
    assert!(
        checked["detail"]
            .as_str()
            .unwrap()
            .starts_with("Private application verified. Payload bytes ")
    );
    private_text(checked);

    // Stale layout and one unit over: both builds imported, and the check
    // refuses each edit. The MCP principal holds no build of either.
    for (name, detail) in [("stale", "tensor ordinal"), ("over", "region shape")] {
        let built = &staged[name];
        for job in clients.http_jobs("work/check-local", &input(built)) {
            let status = clients.http_status(&job);
            let refused = verdict(&status, |id| {
                clients.http("jobs/read", &read_input(id), 200)
            });
            assert_eq!(refused["valid"], false, "{name}: {refused}");
            assert_eq!(refused["detail"], detail);
            private_text(&refused);
        }
        assert_eq!(
            clients.tool("work/check-local", &input(built)),
            error("not-found"),
            "{name}"
        );
    }

    // Inconsistent public run record evidence: the importer refused, so nothing is checked.
    let unbuilt = &staged["unbuilt"];
    let text = unbuilt.to_string();
    assert_eq!(
        clients.http("work/check-local", &input(unbuilt), 404),
        error("not-found")
    );
    assert_eq!(
        clients.cli(
            "work/check-local",
            &["--source", "head", "--payload", &text],
            3
        ),
        error("not-found")
    );
    assert_eq!(
        clients.tool("work/check-local", &input(unbuilt)),
        error("not-found")
    );

    clients.refused(&[("work/check-local", &args, input(valid))]);
    true
}
