//! Release identity: model info, versions and differences reach the
//! foreground daemon. Unchanged heights stay distinct and history without
//! a common panel is labelled as such.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_replay::Stage;
use nacre_store::Release;
use serde_json::{Value, json};

use super::{
    Clients, Fixture,
    checked_archive::{bundle, publish, traces},
    error,
    fixture::{copy_tokenizer, hash_text, write_node_definition},
    foreground::start,
};

// The CLI principal also holds chain/head for the handle outside the model scope.
const SCOPE: &[&str] = &[
    "jobs/page",
    "jobs/status",
    "model/diff",
    "model/info",
    "model/versions",
];
const CLI_GRANT: &[&str] = &[
    "chain/head",
    "jobs/page",
    "jobs/status",
    "model/diff",
    "model/info",
    "model/versions",
];

fn release(reply: &Value) -> Release {
    let raw = URL_SAFE_NO_PAD
        .decode(reply["data"].as_str().unwrap())
        .unwrap();
    Release::decode(&raw).unwrap()
}

fn height(height: u64) -> Value {
    json!({"height":height.to_string()})
}

fn kinds(items: &[Value]) -> Vec<&str> {
    items
        .iter()
        .map(|item| item["kind"].as_str().unwrap())
        .collect()
}

pub(crate) fn release_identity(fixture: &Fixture<'_>) -> bool {
    let data = fixture.data();
    let genesis = write_node_definition(&data);
    copy_tokenizer(&data);
    let head = publish(&data, &bundle(&genesis), Stage::MainOne, 1..=18);
    assert!(traces().block(Stage::MainOne, 18).unwrap().improved());
    fixture.grants(CLI_GRANT, SCOPE);
    let Some((_node, endpoints)) = start(fixture, head) else {
        return false;
    };
    let mut clients = Clients::new(fixture, endpoints, SCOPE);

    // Each height has its own Release on the running daemon. Heights 1 and
    // 2 keep the genesis model but differ in block, height and Release ID.
    let mut releases = Vec::new();
    for h in [0, 1, 2, 16, 17, 18] {
        let text = h.to_string();
        let reply = clients.same(
            "model/info",
            &["--source", &text],
            json!({"source":height(h)}),
        );
        let release = release(&reply);
        assert_eq!(release.point.height, h);
        if h > 0 {
            assert_eq!(
                release.block_id,
                traces().block(Stage::MainOne, h).unwrap().id
            );
        }
        releases.push(reply);
    }
    let (one, two) = (release(&releases[1]), release(&releases[2]));
    assert_eq!(one.point.model, two.point.model);
    assert_ne!(one.id(), two.id());
    assert_ne!(releases[1], releases[2]);
    let landed = release(&releases[5]);
    assert_ne!(landed.point.model, release(&releases[4]).point.model);
    assert_eq!(
        clients.same(
            "model/info",
            &["--source", "head"],
            json!({"source":{"head":true}})
        ),
        releases[5]
    );

    // Versions page in height order through the selected point. The CLI
    // and HTTP principal share a cursor. The MCP principal has its own.
    let input = json!({"source":height(2),"limit":2});
    let first = clients.http("model/versions", &input, 200);
    assert_eq!(
        clients.cli("model/versions", &["--source", "2", "--limit", "2"], 0),
        first
    );
    let own = clients.tool("model/versions", &input);
    assert_eq!(own["data"]["items"], first["data"]["items"]);
    assert!(own["data"]["next_cursor"].is_string());
    assert_ne!(own["data"]["next_cursor"], first["data"]["next_cursor"]);
    assert_eq!(first["data"]["items"][0], releases[0]["data"]);
    assert_eq!(first["data"]["items"][1], releases[1]["data"]);
    let cursor = first["data"]["next_cursor"].as_str().unwrap();
    let next = json!({"source":height(2),"limit":2,"cursor":cursor});
    let rest = clients.http("model/versions", &next, 200);
    assert_eq!(
        clients.cli(
            "model/versions",
            &["--source", "2", "--limit", "2", "--cursor", cursor],
            0
        ),
        rest
    );
    assert_eq!(
        rest["data"],
        json!({"items":[releases[2]["data"]],"next_cursor":null})
    );
    assert_eq!(
        clients.tool("model/versions", &next)["error"]["code"],
        "stale-cursor"
    );

    // Two unchanged heights: one block, no gain and no missing field. The
    // history line carries its own label and never a common panel.
    for pages in clients.job_pages(
        "model/diff",
        &["1", "2"],
        json!({"from":height(1),"to":height(2)}),
    ) {
        assert_eq!(
            kinds(&pages),
            ["block", "fields", "history-without-common-panel"]
        );
        assert_eq!(pages[0]["id"], hash_text(two.block_id));
        assert_eq!(pages[0]["asset"], hash_text(two.point.model));
        assert_eq!(pages[0]["amount"], "0");
        assert_eq!(pages[1]["id"], hash_text(two.id()));
        assert_eq!(pages[1]["account"], hash_text(one.id()));
        assert_eq!(pages[1]["amount"], "0");
    }

    // Across the landing the gain is history from that block's own panel.
    // A requested common panel stays a separate, unavailable entry.
    let panel = hash_text([5; 32]);
    let [http, cli, mcp] = clients.job_pages(
        "model/diff",
        &["16", "18", "--common-panel", &panel],
        json!({"from":height(16),"to":height(18),"common_panel":panel}),
    );
    assert_eq!(http, cli);
    assert_eq!(http, mcp);
    assert_eq!(
        kinds(&http),
        [
            "block",
            "block",
            "fields",
            "history-without-common-panel",
            "common-panel-unavailable"
        ]
    );
    let gain: u128 = http[1]["amount"].as_str().unwrap().parse().unwrap();
    assert!(gain > 0);
    assert_eq!(http[1]["asset"], hash_text(landed.point.model));
    assert_ne!(http[2]["amount"], "0");
    assert_eq!(http[3]["amount"], gain.to_string());
    assert_eq!(http[4]["id"], panel);
    assert_eq!(http[4]["amount"], "0");

    clients.http(
        "model/diff",
        &json!({"from":height(18),"to":height(17)}),
        400,
    );
    assert_eq!(
        clients.cli("model/diff", &["18", "17"], 3),
        error("invalid-argument")
    );
    clients.refused(&[
        (
            "model/info",
            &["--source", "1"],
            json!({"source":height(1)}),
        ),
        (
            "model/versions",
            &["--source", "1"],
            json!({"source":height(1)}),
        ),
        (
            "model/diff",
            &["1", "2"],
            json!({"from":height(1),"to":height(2)}),
        ),
    ]);
    true
}
