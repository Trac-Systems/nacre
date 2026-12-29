use nacre_replay::Stage;
use serde_json::{Value, json};

use super::{
    Clients, Fixture,
    checked_archive::{bundle, publish},
    fixture::{copy_tokenizer, write_node_definition},
    foreground::start,
};

const SCOPE: &[&str] = &[
    "chain/head",
    "jobs/cancel",
    "jobs/status",
    "model/follow",
    "model/pull",
    "model/update",
    "model/verify",
];

fn id(reply: &Value) -> &str {
    assert_eq!(reply["ok"], true, "{reply}");
    reply["data"]["job_id"].as_str().unwrap()
}

pub(crate) fn model_job_clients(fixture: &Fixture<'_>) -> bool {
    let data = fixture.data();
    let genesis = write_node_definition(&data);
    copy_tokenizer(&data);
    let at = publish(&data, &bundle(&genesis), Stage::MainOne, 1..=1);
    fixture.grants(SCOPE, SCOPE);
    let Some((_daemon, endpoints)) = start(fixture, at) else {
        return false;
    };
    let mut clients = Clients::new(fixture, endpoints, SCOPE);

    let checked_head = json!({"source":{"head":true}});
    let pairs = [
        (
            "model/pull",
            &["--source", "head"][..],
            checked_head.clone(),
        ),
        ("model/verify", &["--source", "head"][..], checked_head),
        (
            "model/update",
            &["--to", "head"][..],
            json!({"to":{"head":true}}),
        ),
    ];
    for (operation, flags, input) in pairs {
        let cli = clients.cli(operation, flags, 0);
        let mcp = clients.tool(operation, &input);
        let (cli, mcp) = (clients.cli_status(id(&cli)), clients.mcp_status(id(&mcp)));
        for status in [&cli, &mcp] {
            assert_eq!(status["data"]["state"], "complete", "{status}");
            assert_eq!(status["data"]["result"]["type"], "Artifact");
        }
        assert_eq!(cli["data"]["result"], mcp["data"]["result"]);
    }

    let cli = clients.cli("model/follow", &["--every", "3"], 0);
    let cli = id(&cli);
    assert_eq!(
        clients.cli("jobs/cancel", &["--job-id", cli], 0)["data"]["accepted"],
        true
    );
    assert_eq!(clients.cli_status(cli)["data"]["state"], "cancelled");

    let boundary = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mcp = loop {
        let reply = clients.tool("model/follow", &json!({"head":true}));
        if reply["error"]["code"] != "busy" {
            break reply;
        }
        assert!(std::time::Instant::now() < boundary);
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    let mcp = id(&mcp);
    assert_eq!(
        clients.tool("jobs/cancel", &json!({"job_id":mcp}))["data"]["accepted"],
        true
    );
    assert_eq!(clients.mcp_status(mcp)["data"]["state"], "cancelled");
    clients.mcp.close();
    true
}
