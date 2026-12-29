use nacre_replay::Stage;
use serde_json::{Value, json};

use super::{Case, Key};
use super::{
    Outcome,
    c30::Call,
    checked_archive::{
        bundle, first_trial_author, first_trial_commitments, publish, registration_ids, traces,
    },
    clients::{
        Endpoints, Fixture, Identity,
        Transport::{Tcp, Unix},
    },
    error,
    fixture::{copy_tokenizer, hash_text, write_node_definition},
    foreground::{point, start},
    mcp::Session,
};

pub(super) const CASES: &[Case] = &[Case {
    name: "checked_parent_and_live_windows",
    covers: &[
        Key::Operation("work/parent-status"),
        Key::Operation("work/predicted-risk"),
        Key::Operation("work/release-status"),
        Key::Operation("chain/trials"),
    ],
    run: checked_parent_and_live_windows,
}];

#[test]
#[ignore = "The interface coverage runner executes this case by default"]
fn checked_parent_and_live_windows_real_daemon() {
    let binaries = std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(super::Binaries::build, |target| {
            super::Binaries::build_in(std::path::Path::new(&target))
        });
    let mut fixture = Fixture::new(&binaries);
    let status = checked_parent_and_live_windows(&mut fixture, &Value::Null);
    assert!(!matches!(status, Outcome::Failed));
    if matches!(status, Outcome::BindSkipped) {
        println!("Local listener bind denied for checked_parent_and_live_windows");
    }
}

const PARENT: &str = "work/parent-status";
const RISK: &str = "work/predicted-risk";
const RELEASE: &str = "work/release-status";
const TRIALS: &str = "chain/trials";
const MAIN_SCOPE: &[&str] = &[TRIALS, PARENT, RISK, RELEASE];
const RETRY_SCOPE: &[&str] = &[TRIALS, PARENT];

fn deadline(anchor: &str, start: u64) -> Value {
    json!({"anchor":anchor,"start":start.to_string(),"trial":"0","seal":(start+1).to_string(),
        "draw_height":(start+4).to_string(),"first":(start+7).to_string(),"last":(start+17).to_string()})
}

struct Clients<'a, 'b> {
    fixture: &'a Fixture<'b>,
    endpoints: Endpoints,
    allowed: String,
    denied: String,
    mcp: Session,
}

impl<'a, 'b> Clients<'a, 'b> {
    fn new(fixture: &'a Fixture<'b>, endpoints: Endpoints, scope: &[&str]) -> Self {
        let token = fixture.bootstrap();
        let attach = |operations| {
            let mut input = fixture.attach_body(Identity::Cli, operations);
            input["seconds"] = json!(60);
            endpoints.post(Unix, "/v1/auth/attach", &token, &input.to_string(), 200)
                ["data"]["handle"].as_str().unwrap().to_owned()
        };
        let allowed = attach(scope);
        let denied = attach(&["chain/head"]);
        Self {
            fixture,
            endpoints,
            allowed,
            denied,
            mcp: fixture.mcp(),
        }
    }

    fn both_http(&self, operation: &str, input: &Value, status: u16, expected: &Value) {
        let path = format!("/v1/{operation}");
        for transport in [Unix, Tcp] {
            assert_eq!(
                self.endpoints
                    .post(transport, &path, &self.allowed, &input.to_string(), status),
                *expected
            );
            if status != 400 {
                assert_eq!(
                    self.endpoints
                        .post(transport, &path, &self.denied, &input.to_string(), 403),
                    error("permission-denied"),
                );
            }
        }
    }

    fn compare(
        &mut self,
        operation: &'static str,
        args: &[&str],
        input: Value,
        status: u16,
        expected: Value,
    ) {
        self.both_http(operation, &input, status, &expected);
        assert_eq!(
            Call::new(operation, input).approved_mcp(self.fixture, &mut self.mcp),
            expected,
            "MCP {operation}"
        );
        let (group, method) = operation.split_once('/').unwrap();
        let cli = [group, method]
            .into_iter()
            .chain(args.iter().copied())
            .collect::<Vec<_>>();
        let exit = if status == 200 { 0 } else { 3 };
        assert_eq!(self.fixture.cli_json(&cli, exit), expected);
    }
}

fn checked_parent_and_live_windows(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    let data = fixture.data();
    let genesis = write_node_definition(&data);
    copy_tokenizer(&data);
    let bundle = bundle(&genesis);
    let (first_miss, winner) = first_trial_commitments();
    let main_registrations = registration_ids(Stage::MainTwo, 19);
    let repeated = registration_ids(Stage::MainTwo, 20);
    let [lost] = repeated.as_slice() else {
        panic!("expected one repeated main-chain commitment");
    };
    let lost = *lost;
    assert!(main_registrations.contains(&lost));
    for height in [19, 20] {
        assert!(!registration_ids(Stage::Retry, height).contains(&lost));
    }
    let main = publish(&data, &bundle, Stage::MainOne, 1..=18);
    let main = publish(&data, &bundle, Stage::MainTwo, main.height + 1..=19);

    // This is a client read even when the approved archive is fully available.
    assert_eq!(
        fixture.cli_json(&["work", "parent-status", winner, "--source", "head"], 2),
        error("unavailable")
    );

    fixture.grants(&["chain/head", TRIALS, PARENT, RISK, RELEASE], MAIN_SCOPE);
    let Some((node, endpoints)) = start(fixture, main) else {
        return Outcome::BindSkipped;
    };
    let mut clients = Clients::new(fixture, endpoints, MAIN_SCOPE);
    let at = |height| {
        point(
            main.network,
            height,
            traces().block(Stage::MainTwo, height).unwrap().id,
        )
    };
    let status = fixture.cli_json(&["work", "parent-status", winner, "--source", "17"], 0);
    let link = json!({"commit":winner,"depends_on":null});
    let attempts = json!([link, link]);
    let proposal = json!({"start":"18","uses":"1","structural":false});
    clients.compare(
        RISK,
        &["--source", "17", "--attempts", &attempts.to_string(), "--complete", "true",
          "--proposed", &proposal.to_string()],
        json!({"source":{"height":"17"},"attempts":attempts,"complete":true,"proposed":proposal}),
        200,
        json!({"ok":true,"data":{
            "at":at(17),"attempts":[{
                "commit":winner,"depends_on":null,"link_known":true,"status":status["data"]
            }],
            "coverage_complete":true,"known_live":"1","registered_burn":"0",
            "possible_burn":"0","mismatched_burn":"0","later_starts_per_path_bound":"17",
            "proposed":{"start":"18","burn_if_registered":"0"}
        }}),
    );
    for (height, phase, mask, position) in [
        ("5", "waiting-for-burial", Value::Null, Value::Null),
        ("17", "landing-parent", json!(0), Value::Null),
        ("18", "landed", Value::Null, json!("0")),
    ] {
        let parent = fixture.cli_json(&["work", "parent-status", winner, "--source", height], 0);
        clients.compare(
            RELEASE,
            &[winner, "--source", height],
            json!({"commit":winner,"source":{"height":height}}),
            200,
            json!({"ok":true,"data":{
                "registration":parent["data"],"phase":phase,"signal_mask":mask,
                "accepted_position":position,"fee":"0","disclosures":"0","latest":null,
                "measured":null
            }}),
        );
    }

    for height in 17..=19 {
        for (commit, completed) in [(winner, "landed"), (first_miss, "forfeited")] {
            let author = first_trial_author(commit);
            let live = height == 17;
            let source = if height == 18 {
                json!({"at":at(height)})
            } else {
                json!({"height":height.to_string()})
            };
            let cli_source = if height == 18 {
                at(height).to_string()
            } else {
                height.to_string()
            };
            clients.compare(PARENT, &[commit, "--source", &cli_source],
                json!({"commit":commit, "source":source}), 200,
                json!({"ok":true,"data":{
                    "at":at(height),"commit":commit,"deadline":deadline(&hash_text(genesis.hash()),1),
                    "author":author,"payer":author,"burn":"0","registered":"1",
                    "expected":null,"due":null,"observed":null,"actual":null,
                    "link":"independent","attempt":if live {"live"} else {completed},"occupied":live,
                }}),
            );
        }
        let items: Vec<_> = (height.saturating_sub(16)..=height)
            .map(|start| {
                let anchor = if start == 1 {
                    genesis.hash()
                } else {
                    traces().block(Stage::MainTwo, start - 1).unwrap().id
                };
                deadline(&hash_text(anchor), start)
            })
            .collect();
        clients.compare(
            TRIALS,
            &["--source", &height.to_string()],
            json!({"source":{"height":height.to_string()}}),
            200,
            json!({"ok":true,"data":{"items":items,"next_cursor":null}}),
        );
    }

    let first = fixture.cli_json(&["chain", "trials", "--source", "19", "--limit", "1"], 0);
    let cursor = first["data"]["next_cursor"].as_str().unwrap();
    assert_eq!(
        first["data"]["items"],
        json!([deadline(at(2)["block_id"].as_str().unwrap(), 3)])
    );
    let continuation = json!({"source":{"height":"19"},"cursor":cursor});
    let rest = fixture.cli_json(
        &["chain", "trials", "--source", "19", "--cursor", cursor],
        0,
    );
    clients.both_http(TRIALS, &continuation, 200, &rest);
    assert_eq!(rest["data"]["items"].as_array().unwrap().len(), 16);
    assert_eq!(rest["data"]["items"][0]["start"], "4");
    assert_eq!(rest["data"]["items"][15]["start"], "19");
    assert!(rest["data"]["next_cursor"].is_null());
    assert_eq!(
        Call::new(TRIALS, continuation).approved_mcp(fixture, &mut clients.mcp)["error"]["code"],
        "stale-cursor"
    );
    clients.both_http(
        TRIALS,
        &json!({"source":{"head":true},"limit":0}),
        400,
        &error("invalid-argument"),
    );

    let present = fixture.cli_json(&["work", "parent-status", lost, "--source", "head"], 0);
    assert_eq!(present["data"]["registered"], "19");
    assert_eq!(present["data"]["occupied"], true);
    for (operation, cli, tool, input) in [
        (
            PARENT,
            vec!["work", "parent-status", winner, "--source", "head"],
            "nacre_work_parent_status",
            json!({"commit":winner,"source":{"head":true}}),
        ),
        (
            TRIALS,
            vec!["chain", "trials", "--source", "head"],
            "nacre_chain_trials",
            json!({"source":{"head":true}}),
        ),
    ] {
        fixture.grants(&["chain/head"], &["chain/head"]);
        assert_eq!(
            fixture.cli_json(&cli, 3),
            error("permission-denied"),
            "{operation}"
        );
        assert_eq!(
            clients.mcp.call(tool, &input.to_string())["structuredContent"],
            error("permission-denied")
        );
    }
    clients.mcp.close();
    drop(node);

    let retry = publish(&data, &bundle, Stage::Retry, 18..=20);
    // The retry checks use the narrower trial and parent-status grant.
    fixture.grants(&["chain/head", TRIALS, PARENT], RETRY_SCOPE);
    let Some((_node, endpoints)) = start(fixture, retry) else {
        return Outcome::BindSkipped;
    };
    let mut clients = Clients::new(fixture, endpoints, RETRY_SCOPE);
    clients.compare(
        PARENT,
        &[lost, "--source", "head"],
        json!({"commit":lost,"source":{"head":true}}),
        404,
        error("not-found"),
    );
    let old = at(19);
    let stale = fixture.cli_json(
        &["work", "parent-status", lost, "--source", &old.to_string()],
        3,
    );
    assert_eq!(stale["error"]["code"], "wrong-branch");
    let status = fixture.cli_json(&["work", "parent-status", winner, "--source", "18"], 0);
    assert_eq!(status["data"]["attempt"], "forfeited");
    assert_eq!(status["data"]["occupied"], false);
    assert_eq!(
        status["data"]["at"]["block_id"],
        hash_text(traces().block(Stage::Retry, 18).unwrap().id)
    );
    clients.mcp.close();
    Outcome::Passed
}
