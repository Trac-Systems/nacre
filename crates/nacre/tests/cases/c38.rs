use nacre_order::node::Check;
use serde_json::{Value, json};

use super::{
    Case, Key, Outcome,
    c22::{bind_denied, endpoints, foreground, provision, publish_first},
    c29::attach,
    c30::Call,
    clients::{Fixture, Transport},
    daemon_process::STARTUP_WAIT,
    error,
    fixture::{copy_node_catalog, hash_text},
    foreground::point,
};

const CHECK: &str = "archive/check";

pub(super) const CASES: &[Case] = &[Case {
    name: "archive_custody",
    covers: &[Key::Operation(CHECK)],
    run: archive_custody,
}];

fn archive_custody(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    let data = fixture.data();
    let genesis = provision(&data);
    copy_node_catalog(&data);
    let at = publish_first(&data, &genesis, Check::Sample);
    fixture.grants(&[CHECK], &[CHECK]);

    let (mut child, started) = foreground(fixture, &["--kind", "archive"]);
    if bind_denied(&started) {
        assert_eq!(child.0.wait().unwrap().code(), Some(3));
        return Outcome::BindSkipped;
    }
    let head = point(at.network, at.height, at.block_id);
    assert_eq!(started["ok"], true, "{started}");
    assert_eq!(started["data"]["kind"], "archive");
    assert_eq!(started["data"]["head"], head);

    let challenge = hash_text([8; 32]);
    let origin = genesis.hash();
    let genesis_id = hash_text(origin);
    let input = json!({"challenge":challenge,"genesis":genesis_id,"split":null,"at":head});
    let expected = json!({"ok":true,"data":{"challenge":challenge,"genesis":genesis_id,
        "split":null,"at":head,"boundary":point(at.network, 0, origin),
        "mode":"sample","checked":true,"custody":true,"available":false}});
    let mut foreign = input.clone();
    foreign["genesis"] = json!(hash_text([0; 32]));
    let call = Call::new(CHECK, foreign);
    let denied = call.cli(fixture, 3);
    assert_eq!(denied["error"]["code"], "wrong-branch");
    let mut mcp = fixture.mcp();
    assert_eq!(call.approved_mcp(fixture, &mut mcp), denied);
    mcp.close();

    let endpoints = endpoints(&data);
    let scope = attach(fixture, &endpoints, &[CHECK]);
    let handle = scope["handle"].as_str().unwrap();
    let body = input.to_string();
    assert_eq!(
        endpoints.post(Transport::Tcp, "/v1/archive/check", handle, &body, 403),
        error("permission-denied"),
    );
    // A successful custody claim replays the archive before replying.
    let request = endpoints.request(Transport::Unix, "/v1/archive/check", handle, &body);
    assert_eq!(
        endpoints.send_with_timeout(Transport::Unix, request, 200, STARTUP_WAIT),
        expected,
    );
    Outcome::Passed
}
